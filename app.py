import asyncio
import csv
import hashlib
import hmac
import io
import json
import os
import random
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, Response
from pydantic import BaseModel, Field
from telethon import TelegramClient, events
from telethon.errors import FloodWaitError, PeerFloodError, SessionPasswordNeededError, UserPrivacyRestrictedError
from telethon.sessions import StringSession
from telethon.tl.functions.channels import GetParticipantsRequest
from telethon.tl.functions.messages import GetDialogsRequest, GetStickersRequest
from telethon.tl.types import (
    ChannelParticipantsAdmins,
    InputPeerChannel,
    InputPeerEmpty,
    PeerChannel,
    User,
    UserStatusLastMonth,
    UserStatusLastWeek,
    UserStatusOffline,
    UserStatusOnline,
    UserStatusRecently,
)

try:
    import psycopg2
    HAS_PSYCOPG2 = True
except ImportError:
    HAS_PSYCOPG2 = False

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
DATA_DIR = Path(os.environ.get("DATA_DIR", "./data")).resolve()
INDEX_FILE = Path(__file__).resolve().parent / "templates" / "index.html"

ENV_API_ID = int(os.environ.get("API_ID", "0") or "0")
ENV_API_HASH = os.environ.get("API_HASH", "")
ENV_TG_SESSION = os.environ.get("TG_SESSION", "")
ENV_APP_PASSWORD = os.environ.get("APP_PASSWORD", "")

app = FastAPI(title="TG Scraper Pro v7")

PENDING_LOGINS: dict[str, dict] = {}
ACTIVE_TOKENS: dict[str, float] = {}

AUTO_SEND_STATE = {
    "running": False,
    "stop_requested": False,
    "paused": False,
    "account_id": "",
    "total": 0,
    "done": 0,
    "sent": 0,
    "failed": 0,
    "skipped": 0,
    "current_target": "",
    "logs": [],
    "started_at": "",
}
AUTO_SEND_TASK: asyncio.Task | None = None

AI_ACCOUNT_STATES: dict[str, dict] = {}
AI_ACCOUNT_TASKS: dict[str, asyncio.Task] = {}
CHAT_MEMORY: dict[str, list[dict]] = {}
GLOBAL_LAST_REPLY_TS: dict[str, float] = {}


# --- STORAGE LAYER (PostgreSQL / Supabase + local JSON mirror) ---

def _pg_conn():
    if not DATABASE_URL or not HAS_PSYCOPG2:
        return None
    return psycopg2.connect(DATABASE_URL)


def init_db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = _pg_conn()
    if conn:
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS kv_store (
                            key TEXT PRIMARY KEY,
                            value JSONB NOT NULL,
                            updated_at TIMESTAMPTZ DEFAULT NOW()
                        );
                    """)
        finally:
            conn.close()


def kv_get(key: str, default):
    conn = _pg_conn()
    if conn:
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT value FROM kv_store WHERE key = %s", (key,))
                row = cur.fetchone()
                if row is not None:
                    return row[0]
        except Exception as e:
            print(f"DB read error ({key}): {e}")
        finally:
            conn.close()
    path = DATA_DIR / f"{key}.json"
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return default


def kv_set(key: str, value) -> None:
    conn = _pg_conn()
    if conn:
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO kv_store (key, value, updated_at)
                        VALUES (%s, %s, NOW())
                        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW();
                    """, (key, json.dumps(value, ensure_ascii=False)))
        except Exception as e:
            print(f"DB write error ({key}): {e}")
        finally:
            conn.close()
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / f"{key}.json"
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")


init_db()


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    if not stored or "$" not in stored:
        return False
    salt, expected = stored.split("$", 1)
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return hmac.compare_digest(actual, expected)


def get_auth_config() -> dict:
    cfg = kv_get("auth_config", None)
    if cfg is None:
        cfg = {"enabled": True, "password_hash": hash_password(ENV_APP_PASSWORD)} if ENV_APP_PASSWORD else {"enabled": False, "password_hash": ""}
        kv_set("auth_config", cfg)
    return cfg


def get_api_config() -> dict:
    cfg = kv_get("api_config", None)
    if cfg is None:
        cfg = {
            "api_id": ENV_API_ID,
            "api_hash": ENV_API_HASH,
            "gemini_api_key": "",
            "gemini_model": "gemini-helium",
        }
        if ENV_API_ID and ENV_API_HASH:
            kv_set("api_config", cfg)
    return cfg


def get_account_personas(account_id: str) -> list[dict]:
    per_acc = kv_get("account_personas", {})
    if account_id in per_acc and per_acc[account_id]:
        return per_acc[account_id]
    default_list = [{
        "id": "p_default",
        "name": "Sam",
        "gender": "unspecified",
        "age": "24",
        "country": "India",
        "bio": "Chill, smart, funny, friendly person who loves chatting worldwide",
        "behaviour": "friendly",
        "system_prompt": "Chat like a real human on Telegram. Keep it short, natural, and engaging.",
    }]
    per_acc[account_id] = default_list
    kv_set("account_personas", per_acc)
    return default_list


def save_account_personas(account_id: str, personas: list[dict]) -> None:
    per_acc = kv_get("account_personas", {})
    per_acc[account_id] = personas
    kv_set("account_personas", per_acc)


def get_account_ai_config(account_id: str) -> dict:
    all_cfgs = kv_get("account_ai_configs", {})
    if account_id in all_cfgs:
        return all_cfgs[account_id]
    return {
        "dm_ai": {
            "enabled": True,
            "mode": "ai",
            "persona_id": "p_default",
            "fixed_messages": ["hey check out the group link in my bio"],
            "fixed_delay_sec": 8,
            "custom_prompt": "",
            "user_style_overrides": {},
        },
        "group_ai": {
            "enabled": True,
            "mode": "ai",
            "persona_id": "p_default",
            "never_send_links": True,
            "gradual_bio_promo": False,
            "promo_after_msgs": 4,
            "reply_random_group_msg": False,
            "random_reply_chance": 0.2,
            "force_group_talk": False,
            "force_group_ids": [],
            "force_group_interval_sec": 180,
            "custom_prompt": "",
            "user_style_overrides": {},
        },
        "duration_minutes": 60,
        "min_reply_gap_sec": 15,
        "typing_simulation": True,
        "min_delay_sec": 2,
        "max_delay_sec": 6,
        "strip_ai_punctuation": True,
        "cooldown_per_user_sec": 12,
        "emoji_chance": 0.25,
        "sticker_chance": 0.12,
        "quiet_hours_enabled": False,
        "quiet_start_hour": 1,
        "quiet_end_hour": 6,
        "max_replies_per_hour": 60,
        "ignore_bots_and_cmds": True,
        "reply_language_match": True,
        "max_reply_words": 18,
        "blacklist_users": [],
        "whitelist_users": [],
        "keyword_triggers": {},
    }


def save_account_ai_config(account_id: str, cfg: dict) -> None:
    all_cfgs = kv_get("account_ai_configs", {})
    all_cfgs[account_id] = cfg
    kv_set("account_ai_configs", all_cfgs)


def append_ai_reply_log(account_id: str, entry: dict) -> None:
    entry.setdefault("id", f"log_{secrets.token_hex(5)}")
    entry.setdefault("starred", False)
    all_logs = kv_get("account_ai_logs", {})
    logs = all_logs.get(account_id, [])
    logs.insert(0, entry)
    if len(logs) > 500:
        logs = logs[:500]
    all_logs[account_id] = logs
    kv_set("account_ai_logs", all_logs)


def is_token_valid(token: str) -> bool:
    if not token:
        return False
    exp = ACTIVE_TOKENS.get(token)
    if not exp or exp < time.time():
        ACTIVE_TOKENS.pop(token, None)
        return False
    return True


def require_auth(authorization: str = Header(default=""), x_app_token: str = Header(default="")):
    cfg = get_auth_config()
    if not cfg.get("enabled"):
        return
    token = x_app_token.strip()
    if not token and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    if not is_token_valid(token):
        raise HTTPException(status_code=401, detail="App password required")


def get_accounts() -> list[dict]:
    accounts = kv_get("accounts", [])
    if not accounts and ENV_API_ID and ENV_API_HASH and ENV_TG_SESSION:
        accounts = [{
            "id": "env_default",
            "label": "Default Env Account",
            "real_name": "Default Env Account",
            "username": "",
            "phone": "ENV",
            "api_id": ENV_API_ID,
            "api_hash": ENV_API_HASH,
            "session": ENV_TG_SESSION,
        }]
    return accounts


def get_account_or_404(account_id: str) -> dict:
    for acc in get_accounts():
        if acc["id"] == account_id:
            return acc
    raise HTTPException(status_code=404, detail="Telegram account not found")


def make_client(acc: dict) -> TelegramClient:
    api_cfg = get_api_config()
    api_id = int(acc.get("api_id") or api_cfg.get("api_id") or 0)
    api_hash = acc.get("api_hash") or api_cfg.get("api_hash") or ""
    if not api_id or not api_hash:
        raise HTTPException(status_code=400, detail="API ID and API Hash are not configured.")
    return TelegramClient(StringSession(acc["session"]), api_id, api_hash)


def resolve_spintax(text: str) -> str:
    pattern = re.compile(r"\{([^{}]+)\}")
    while True:
        match = pattern.search(text)
        if not match:
            break
        choices = match.group(1).split("|")
        text = text[:match.start()] + random.choice(choices) + text[match.end():]
    return text


def apply_vars(text: str, user_info: dict | None = None) -> str:
    t = resolve_spintax(text)
    if user_info:
        t = t.replace("{name}", user_info.get("name") or "friend")
        t = t.replace("{username}", f"@{user_info['username']}" if user_info.get("username") else (user_info.get("name") or "friend"))
        t = t.replace("{id}", str(user_info.get("id", "")))
    return t


def humanize_text(text: str, strip_punct: bool = True, never_links: bool = False, allow_emoji: bool = True) -> str:
    out = text.strip()
    if never_links:
        out = re.sub(r"https?://\S+", "", out)
        out = re.sub(r"\bt\.me/\S+", "", out)
    if len(out) > 2 and out[0] in ('"', "'") and out[-1] in ('"', "'"):
        out = out[1:-1].strip()
    if strip_punct:
        out = re.sub(r"[.\-_—–;:*`~\"#]", " ", out)
        out = re.sub(r"\s+", " ", out).strip()
        if out and out[0].isupper() and random.random() < 0.75:
            out = out[0].lower() + out[1:]
    if allow_emoji and random.random() < 0.35:
        emojis = ["😂", "🔥", "💀", "😭", "✨", "👀", "🤝", "😅", "🫡", "❤️"]
        out = f"{out} {random.choice(emojis)}".strip()
    return out.strip() or "haha yeah makes sense"


def format_time_ago(dt: datetime) -> str:
    now = datetime.now(timezone.utc)
    total_seconds = max(0, int((now - dt).total_seconds()))
    if total_seconds < 60:
        return f"{total_seconds}s ago"
    if total_seconds < 3600:
        return f"{total_seconds // 60}m ago"
    if total_seconds < 86400:
        return f"{total_seconds // 3600}h ago"
    return f"{total_seconds // 86400}d ago"


def get_last_seen_info(user: User) -> tuple[str, int]:
    st = user.status
    now_ts = int(datetime.now(timezone.utc).timestamp())
    if isinstance(st, UserStatusOnline):
        return "Online", now_ts
    if isinstance(st, UserStatusRecently):
        return "Recently", now_ts - 600
    if isinstance(st, UserStatusOffline) and st.was_online:
        return format_time_ago(st.was_online), int(st.was_online.timestamp())
    if isinstance(st, UserStatusLastWeek):
        return "Last week", now_ts - 86400 * 5
    if isinstance(st, UserStatusLastMonth):
        return "Last month", now_ts - 86400 * 25
    return "Hidden", 0


async def get_admin_ids(client: TelegramClient, entity) -> set[int]:
    admin_ids: set[int] = set()
    try:
        offset, limit = 0, 200
        while True:
            participants = await client(GetParticipantsRequest(
                channel=entity, filter=ChannelParticipantsAdmins(), offset=offset, limit=limit, hash=0
            ))
            if not participants.users:
                break
            for u in participants.users:
                admin_ids.add(u.id)
            if len(participants.users) < limit:
                break
            offset += len(participants.users)
    except Exception:
        pass
    return admin_ids


async def fetch_group_members_set(
    client: TelegramClient, me_id: int, chat_map: dict[int, object], gid: int, access_hash: int | None = None, days: int | None = None, max_messages: int = 25000
) -> tuple[dict[int, dict], str | None]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=days) if days else None
    members: dict[int, dict] = {}
    try:
        chat = chat_map.get(gid)
        entity = chat if chat is not None else (InputPeerChannel(gid, access_hash) if access_hash is not None else await client.get_entity(PeerChannel(gid)))
        admin_ids = await get_admin_ids(client, entity)
        group_title = getattr(entity, "title", str(gid))
        msg_count = 0
        async for message in client.iter_messages(entity, limit=max_messages):
            if cutoff and (not message.date or message.date < cutoff):
                break
            msg_count += 1
            if msg_count % 2000 == 0:
                await asyncio.sleep(0.3)
            sender = message.sender
            if not isinstance(sender, User) or sender.bot or sender.id == me_id or sender.id in admin_ids:
                continue
            uid = sender.id
            if uid not in members:
                full_name = f"{sender.first_name or ''} {sender.last_name or ''}".strip() or "User"
                ls_label, ls_ts = get_last_seen_info(sender)
                members[uid] = {
                    "id": uid, "name": full_name, "username": sender.username,
                    "is_premium": bool(getattr(sender, "premium", False)), "has_photo": bool(sender.photo),
                    "msg_count": 1, "groups": [group_title], "raw_date": message.date,
                    "last_msg_ts": int(message.date.timestamp()), "time_ago": format_time_ago(message.date),
                    "last_seen": ls_label, "last_seen_ts": ls_ts,
                }
            else:
                members[uid]["msg_count"] += 1
                if message.date > members[uid]["raw_date"]:
                    members[uid]["raw_date"] = message.date
                    members[uid]["last_msg_ts"] = int(message.date.timestamp())
                    members[uid]["time_ago"] = format_time_ago(message.date)
        await asyncio.sleep(0.5)
        return members, None
    except Exception as e:
        return {}, f"{gid}: {e}"


BEHAVIOUR_PROMPTS = {
    "none": "",
    "friendly": "Warm, chill, friendly, casual human tone.",
    "funny": "Witty, playful, genuinely funny humor.",
    "romantic": "Sweet, warm, lightly flirty and romantic while staying respectful.",
    "sarcastic": "Clever, dry, playful sarcastic banter without being mean or hateful.",
    "roast": "Cheeky lighthearted playful roast with no slurs or hate.",
    "smart": "Sharp, intelligent, witty, kind-hearted conversationalist.",
    "group_promo": "Naturally mention you hang out in a chill international chat group linked in your bio.",
}


async def test_gemini_key(api_key: str, model: str = "gemini-helium") -> tuple[bool, str]:
    api_key = (api_key or "").strip()
    if not api_key:
        return False, "Gemini API key is empty."
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            res = await client.post(url, json={"contents": [{"role": "user", "parts": [{"text": "say ok"}]}], "generationConfig": {"maxOutputTokens": 10}})
            if res.status_code == 200:
                return True, f"Connected successfully using {model}"
            err_msg = res.text
            try:
                err_msg = res.json().get("error", {}).get("message", res.text)
            except Exception:
                pass
            return False, f"Gemini API error ({res.status_code}): {err_msg}"
    except Exception as e:
        return False, f"Connection error: {e}"


async def generate_ai_reply(
    user_text: str, sender_name: str, persona: dict, style_override: str, custom_prompt: str,
    history: list[dict], never_links: bool, bio_promo_hint: bool, strip_punct: bool,
    allow_emoji: bool, max_words: int, lang_match: bool,
) -> tuple[str | None, str | None]:
    api_cfg = get_api_config()
    api_key = (api_cfg.get("gemini_api_key") or "").strip()
    if not api_key:
        return None, "Gemini API key not configured"

    preferred_model = (api_cfg.get("gemini_model") or "gemini-helium").strip()
    models_to_try = [preferred_model]
    for fb in ("gemini-helium", "gemini-3.5-flash-lite", "gemini-3.8-flash", "gemini-2.5-flash-lite"):
        if fb not in models_to_try:
            models_to_try.append(fb)

    behaviour = style_override or persona.get("behaviour") or "friendly"
    beh_desc = BEHAVIOUR_PROMPTS.get(behaviour, "")

    rules = [
        f"Your name is {persona.get('name') or 'Alex'}.",
        f"Gender: {persona.get('gender')}." if persona.get("gender") and persona.get("gender") != "unspecified" else "",
        f"Age: {persona.get('age')}." if persona.get("age") else "",
        f"Country: {persona.get('country')}." if persona.get("country") else "",
        f"Bio: {persona.get('bio')}." if persona.get("bio") else "",
        persona.get("system_prompt", "").strip(),
        beh_desc,
        custom_prompt.strip(),
        f"Reply in at most {max_words} words like a real Telegram user.",
        "Match the user's language naturally." if lang_match else "",
        "NEVER use periods, hyphens, dashes, underscores, quotes, semicolons, or bullet points.",
        "NEVER share or invent links." if never_links else "",
        "Gradually mention the group link in your bio." if bio_promo_hint else "",
    ]
    sys_prompt = " ".join(r for r in rules if r)

    contents = [{"role": h["role"], "parts": [{"text": h["text"]}]} for h in history[-6:]]
    contents.append({"role": "user", "parts": [{"text": f"{sender_name}: {user_text}"}]})

    payload = {
        "system_instruction": {"parts": [{"text": sys_prompt}]},
        "contents": contents,
        "generationConfig": {"temperature": 1.0, "topP": 0.95, "maxOutputTokens": 90},
    }

    last_err = ""
    for model in models_to_try:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
        try:
            async with httpx.AsyncClient(timeout=20) as client:
                res = await client.post(url, json=payload)
                if res.status_code == 200:
                    cands = res.json().get("candidates", [])
                    if cands:
                        parts = cands[0].get("content", {}).get("parts", [])
                        if parts and parts[0].get("text"):
                            clean = humanize_text(parts[0]["text"].strip(), strip_punct=strip_punct, never_links=never_links, allow_emoji=allow_emoji)
                            return clean, None
                else:
                    try:
                        last_err = f"{model} ({res.status_code}): {res.json().get('error', {}).get('message', res.text)}"
                    except Exception:
                        last_err = f"{model} ({res.status_code}): {res.text[:150]}"
        except Exception as e:
            last_err = f"{model}: {e}"
    return None, last_err or "Gemini API failed"


# --- MODELS ---

class AuthUnlockRequest(BaseModel):
    password: str = ""

class AuthUpdateRequest(BaseModel):
    enabled: bool
    current_password: str = ""
    new_password: str = ""

class ApiConfigRequest(BaseModel):
    api_id: int
    api_hash: str
    gemini_api_key: str = ""
    gemini_model: str = "gemini-helium"

class PersonaModel(BaseModel):
    id: str = ""
    name: str
    gender: str = "unspecified"
    age: str = ""
    country: str = ""
    bio: str = ""
    behaviour: str = "friendly"
    system_prompt: str = ""

class StringAccountRequest(BaseModel):
    label: str = ""
    session: str

class SendCodeRequest(BaseModel):
    phone: str

class SignInRequest(BaseModel):
    login_id: str
    code: str
    password: str = ""

class DirectSendRequest(BaseModel):
    account_id: str
    target: str
    message: str

class AutoSendStartRequest(BaseModel):
    account_id: str
    targets: list[dict] = Field(..., min_length=1)
    messages: list[str] = Field(..., min_length=1)
    rotate: bool = True
    delay_min: int = Field(default=60, ge=3, le=3600)
    delay_max: int = Field(default=120, ge=3, le=3600)
    daily_limit: int = Field(default=25, ge=1, le=200)
    skip_already_sent: bool = True
    stop_after_fails: int = Field(default=4, ge=1, le=20)

class AccountAiConfigUpdate(BaseModel):
    dm_ai: dict
    group_ai: dict
    duration_minutes: int = 60
    min_reply_gap_sec: int = 15
    typing_simulation: bool = True
    min_delay_sec: int = 2
    max_delay_sec: int = 6
    strip_ai_punctuation: bool = True
    cooldown_per_user_sec: int = 12
    emoji_chance: float = 0.25
    sticker_chance: float = 0.12
    quiet_hours_enabled: bool = False
    quiet_start_hour: int = 1
    quiet_end_hour: int = 6
    max_replies_per_hour: int = 60
    ignore_bots_and_cmds: bool = True
    reply_language_match: bool = True
    max_reply_words: int = 18
    blacklist_users: list[str] = Field(default_factory=list)
    whitelist_users: list[str] = Field(default_factory=list)
    keyword_triggers: dict[str, str] = Field(default_factory=dict)

class AiStartRequest(BaseModel):
    account_id: str
    duration_minutes: int | None = None

class GroupRef(BaseModel):
    id: int
    access_hash: int | None = None
    title: str = ""

class ScrapeRequest(BaseModel):
    account_id: str
    groups: list[GroupRef] = Field(..., min_length=1)
    days: int = Field(default=2, ge=1, le=30)
    save_name: str = ""
    exclude_group_id: int | None = None
    exclude_group_hash: int | None = None
    exclude_group_title: str = ""
    scrape_exclude_if_missing: bool = True
    dedupe_with_saved: bool = False

class ShortlistSaveRequest(BaseModel):
    source_save_id: str
    section: Literal["all", "premium", "usernames", "ids_only", "shortlist"] = "all"
    user_ids: list[int]
    title: str = ""

class FilterRemoveRequest(BaseModel):
    section: Literal["all", "premium", "usernames", "ids_only", "shortlist"] = "all"
    remove_ids: list[int]

class RenameSaveRequest(BaseModel):
    title: str

class MergeSavesRequest(BaseModel):
    save_ids: list[str]
    title: str = ""

class NoteRequest(BaseModel):
    uid: int
    note: str

class SyncStateRequest(BaseModel):
    clicked_ids: list[int] | None = None
    shortlist_ids: list[int] | None = None

class BackupImportRequest(BaseModel):
    bundle: dict


def split_sections(users: list[dict], shortlist_ids: list[int] | None = None) -> dict:
    short_set = set(int(x) for x in (shortlist_ids or []))
    return {
        "all": users,
        "premium": [u for u in users if u.get("is_premium")],
        "usernames": [u for u in users if u.get("username")],
        "ids_only": [u for u in users if not u.get("username")],
        "shortlist": [u for u in users if int(u["id"]) in short_set],
    }


def _append_log(state: dict, text: str, max_len: int = 120):
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    state["logs"].insert(0, f"[{ts}] {text}")
    if len(state["logs"]) > max_len:
        state["logs"] = state["logs"][:max_len]


# --- AUTO-SENDER WORKER ---

async def run_auto_send_worker(req: AutoSendStartRequest):
    acc = get_account_or_404(req.account_id)
    sent_history: list[int] = kv_get("sent_history", [])
    sent_set = set(int(x) for x in sent_history)
    consec_fails = 0
    AUTO_SEND_STATE.update({"running": True, "stop_requested": False, "paused": False, "account_id": req.account_id, "total": min(len(req.targets), req.daily_limit), "done": 0, "sent": 0, "failed": 0, "skipped": 0, "current_target": "", "logs": [], "started_at": datetime.now(timezone.utc).isoformat()})
    try:
        async with make_client(acc) as client:
            for idx, target in enumerate(req.targets):
                if AUTO_SEND_STATE["stop_requested"] or AUTO_SEND_STATE["sent"] >= req.daily_limit:
                    break
                while AUTO_SEND_STATE["paused"] and not AUTO_SEND_STATE["stop_requested"]:
                    await asyncio.sleep(1)
                uid = int(target.get("id") or 0)
                uname = target.get("username")
                label = f"@{uname}" if uname else (target.get("name") or str(uid))
                AUTO_SEND_STATE["current_target"] = label
                if req.skip_already_sent and uid and uid in sent_set:
                    AUTO_SEND_STATE["skipped"] += 1; AUTO_SEND_STATE["done"] += 1
                    _append_log(AUTO_SEND_STATE, f"SKIP {label}")
                    continue
                text = apply_vars(req.messages[idx % len(req.messages)] if req.rotate else req.messages[0], target)
                try:
                    await client.send_message(f"@{uname}" if uname else uid, text)
                    AUTO_SEND_STATE["sent"] += 1; AUTO_SEND_STATE["done"] += 1; consec_fails = 0
                    if uid:
                        sent_set.add(uid); sent_history.append(uid); kv_set("sent_history", list(dict.fromkeys(sent_history))[-5000:])
                    _append_log(AUTO_SEND_STATE, f"SENT -> {label}")
                except FloodWaitError as fe:
                    AUTO_SEND_STATE["failed"] += 1; AUTO_SEND_STATE["done"] += 1
                    _append_log(AUTO_SEND_STATE, f"FLOODWAIT {fe.seconds}s on {label}")
                    break
                except Exception as e:
                    AUTO_SEND_STATE["failed"] += 1; AUTO_SEND_STATE["done"] += 1; consec_fails += 1
                    _append_log(AUTO_SEND_STATE, f"FAIL {label}: {e}")
                if consec_fails >= req.stop_after_fails:
                    break
                if AUTO_SEND_STATE["sent"] < req.daily_limit and idx < len(req.targets) - 1:
                    wait_s = random.randint(min(req.delay_min, req.delay_max), max(req.delay_min, req.delay_max))
                    for _ in range(wait_s):
                        if AUTO_SEND_STATE["stop_requested"]:
                            break
                        await asyncio.sleep(1)
    finally:
        AUTO_SEND_STATE["running"] = False; AUTO_SEND_STATE["current_target"] = ""


# --- DUAL AI WORKER ---

async def run_ai_reply_worker(account_id: str, duration_minutes: int):
    acc = get_account_or_404(account_id)
    end_ts = time.time() + duration_minutes * 60
    acc_name = acc.get("real_name") or acc["id"]
    state = {"running": True, "stop_requested": False, "account_id": account_id, "account_name": acc_name, "ends_at": int(end_ts), "replies_sent": 0, "group_msgs_sent": 0, "last_error": ""}
    AI_ACCOUNT_STATES[account_id] = state
    last_user_reply_ts: dict[int, float] = {}
    conv_counts: dict[str, int] = {}
    reply_timestamps: list[float] = []
    reply_lock = asyncio.Lock()
    fixed_idx = 0

    try:
        async with make_client(acc) as client:
            me = await client.get_me()
            sticker_docs = []
            try:
                ss = await client(GetStickersRequest(hash=0))
                sticker_docs = getattr(ss, "documents", []) or []
            except Exception:
                sticker_docs = []

            @client.on(events.NewMessage(incoming=True))
            async def handler(event):
                nonlocal fixed_idx
                if state["stop_requested"] or time.time() > end_ts:
                    return
                cfg = get_account_ai_config(account_id)
                is_group = bool(event.is_group or event.is_channel)
                sub = cfg["group_ai"] if is_group else cfg["dm_ai"]
                if not sub.get("enabled"):
                    return

                sender = await event.get_sender()
                if not isinstance(sender, User) or sender.bot or sender.id == me.id:
                    return

                text = (event.raw_text or "").strip()
                if not text:
                    return
                if cfg.get("ignore_bots_and_cmds", True) and text.startswith("/"):
                    return

                uname = sender.username or ""
                uid_str = str(sender.id)
                bl = {x.lower().lstrip("@") for x in (cfg.get("blacklist_users") or [])}
                wl = {x.lower().lstrip("@") for x in (cfg.get("whitelist_users") or [])}
                if (uname.lower() in bl or uid_str in bl) and not (uname.lower() in wl or uid_str in wl):
                    return

                if cfg.get("quiet_hours_enabled"):
                    hr = datetime.now().hour
                    qs, qe = int(cfg.get("quiet_start_hour", 1)), int(cfg.get("quiet_end_hour", 6))
                    if (qs <= qe and qs <= hr < qe) or (qs > qe and (hr >= qs or hr < qe)):
                        return

                now_t = time.time()
                reply_timestamps[:] = [t for t in reply_timestamps if now_t - t < 3600]
                if len(reply_timestamps) >= int(cfg.get("max_replies_per_hour", 60)):
                    return

                if now_t - last_user_reply_ts.get(sender.id, 0) < int(cfg.get("cooldown_per_user_sec", 12)):
                    return

                if is_group:
                    mentioned = bool(event.mentioned or event.is_reply)
                    if not mentioned and not sub.get("reply_random_group_msg"):
                        return
                    if not mentioned and random.random() > float(sub.get("random_reply_chance", 0.2)):
                        return

                min_gap = max(3, int(cfg.get("min_reply_gap_sec", 15)))
                async with reply_lock:
                    elapsed = time.time() - GLOBAL_LAST_REPLY_TS.get(account_id, 0)
                    if elapsed < min_gap:
                        await asyncio.sleep(min_gap - elapsed)
                    if state["stop_requested"]:
                        return

                    sname = f"{sender.first_name or ''}".strip() or "friend"
                    chat_obj = await event.get_chat()
                    chat_title = getattr(chat_obj, "title", None) or ("Private DM" if not is_group else str(event.chat_id))

                    personas = {p["id"]: p for p in get_account_personas(account_id)}
                    persona = personas.get(sub.get("persona_id")) or next(iter(personas.values()), {"name": acc_name, "behaviour": "friendly"})
                    overrides = {str(k).lower().lstrip("@"): v for k, v in (sub.get("user_style_overrides") or {}).items()}
                    style_ov = overrides.get(uname.lower()) or overrides.get(uid_str) or ""

                    mem_key = f"{account_id}:{event.chat_id}:{sender.id}"
                    history = CHAT_MEMORY.setdefault(mem_key, [])
                    conv_counts[mem_key] = conv_counts.get(mem_key, 0) + 1

                    never_links = bool(sub.get("never_send_links", True)) if is_group else False
                    bio_promo_hint = bool(is_group and sub.get("gradual_bio_promo") and conv_counts[mem_key] >= int(sub.get("promo_after_msgs", 4)))
                    allow_emoji = random.random() < float(cfg.get("emoji_chance", 0.25))

                    # Check keyword triggers first
                    kw_reply = None
                    for kw, resp in (cfg.get("keyword_triggers") or {}).items():
                        if kw.lower() in text.lower():
                            kw_reply = humanize_text(resolve_spintax(resp), strip_punct=bool(cfg.get("strip_ai_punctuation", True)), never_links=never_links, allow_emoji=allow_emoji)
                            break

                    reply_text, err = kw_reply, None
                    if not reply_text:
                        if sub.get("mode") == "fixed":
                            fmsgs = sub.get("fixed_messages") or ["hey check out the group link in my bio"]
                            reply_text = humanize_text(resolve_spintax(fmsgs[fixed_idx % len(fmsgs)]), strip_punct=bool(cfg.get("strip_ai_punctuation", True)), never_links=never_links, allow_emoji=allow_emoji)
                            fixed_idx += 1
                        else:
                            reply_text, err = await generate_ai_reply(
                                user_text=text, sender_name=sname, persona=persona, style_override=style_ov,
                                custom_prompt=sub.get("custom_prompt", ""), history=history, never_links=never_links,
                                bio_promo_hint=bio_promo_hint, strip_punct=bool(cfg.get("strip_ai_punctuation", True)),
                                allow_emoji=allow_emoji, max_words=int(cfg.get("max_reply_words", 18)),
                                lang_match=bool(cfg.get("reply_language_match", True)),
                            )

                    if err or not reply_text:
                        state["last_error"] = err or "Empty AI reply"
                        append_ai_reply_log(account_id, {"time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), "account": acc_name, "type": "GROUP" if is_group else "DM", "where": chat_title, "user": f"{sname} (@{uname})" if uname else sname, "user_id": sender.id, "persona": persona.get("name", ""), "style": style_ov or persona.get("behaviour", ""), "incoming": text[:160], "reply": "", "status": "ERROR", "error": err or "Unknown"})
                        return

                    if cfg.get("typing_simulation", True):
                        try:
                            async with client.action(event.chat_id, "typing"):
                                await asyncio.sleep(random.randint(int(cfg.get("min_delay_sec", 2)), max(int(cfg.get("min_delay_sec", 2)), int(cfg.get("max_delay_sec", 6)))))
                        except Exception:
                            pass

                    sent_kind = "TEXT"
                    try:
                        if sticker_docs and random.random() < float(cfg.get("sticker_chance", 0.12)):
                            await event.reply(file=random.choice(sticker_docs))
                            sent_kind = "STICKER"
                        else:
                            await event.reply(reply_text)
                        GLOBAL_LAST_REPLY_TS[account_id] = time.time()
                        reply_timestamps.append(time.time())
                        last_user_reply_ts[sender.id] = time.time()
                        state["replies_sent"] += 1
                        history.append({"role": "user", "text": f"{sname}: {text}"})
                        history.append({"role": "model", "text": reply_text})
                        if len(history) > 12:
                            CHAT_MEMORY[mem_key] = history[-12:]
                        append_ai_reply_log(account_id, {"time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), "account": acc_name, "type": "GROUP" if is_group else "DM", "where": chat_title, "user": f"{sname} (@{uname})" if uname else sname, "user_id": sender.id, "persona": persona.get("name", ""), "style": style_ov or persona.get("behaviour", ""), "incoming": text[:160], "reply": f"[{sent_kind}] {reply_text}", "status": "SENT", "error": ""})
                    except Exception as e:
                        state["last_error"] = str(e)
                        append_ai_reply_log(account_id, {"time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), "account": acc_name, "type": "GROUP" if is_group else "DM", "where": chat_title, "user": f"{sname} (@{uname})" if uname else sname, "user_id": sender.id, "persona": persona.get("name", ""), "style": style_ov or persona.get("behaviour", ""), "incoming": text[:160], "reply": reply_text, "status": "SEND_FAIL", "error": str(e)})

            last_force_ts = 0.0
            while time.time() < end_ts and not state["stop_requested"]:
                cfg = get_account_ai_config(account_id)
                gsub = cfg["group_ai"]
                if gsub.get("enabled") and gsub.get("force_group_talk") and gsub.get("force_group_ids"):
                    interval = max(30, int(gsub.get("force_group_interval_sec", 180)))
                    if time.time() - last_force_ts >= interval:
                        gid = random.choice(gsub["force_group_ids"])
                        personas = {p["id"]: p for p in get_account_personas(account_id)}
                        persona = personas.get(gsub.get("persona_id")) or next(iter(personas.values()), {"name": acc_name, "behaviour": "friendly"})
                        msg, err = await generate_ai_reply(
                            user_text="start a fun casual topic in this group chat", sender_name="Group",
                            persona=persona, style_override="", custom_prompt=gsub.get("custom_prompt", ""),
                            history=[], never_links=bool(gsub.get("never_send_links", True)),
                            bio_promo_hint=bool(gsub.get("gradual_bio_promo", False)),
                            strip_punct=bool(cfg.get("strip_ai_punctuation", True)),
                            allow_emoji=True, max_words=int(cfg.get("max_reply_words", 18)),
                            lang_match=False,
                        )
                        if msg and not err:
                            try:
                                await client.send_message(PeerChannel(int(gid)), msg)
                                GLOBAL_LAST_REPLY_TS[account_id] = time.time()
                                state["group_msgs_sent"] += 1
                                append_ai_reply_log(account_id, {"time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), "account": acc_name, "type": "GROUP_AUTO", "where": str(gid), "user": "(starter)", "user_id": 0, "persona": persona.get("name", ""), "style": persona.get("behaviour", ""), "incoming": "", "reply": msg, "status": "SENT", "error": ""})
                            except Exception as e:
                                state["last_error"] = str(e)
                        last_force_ts = time.time()
                await asyncio.sleep(2)
    except Exception as e:
        state["last_error"] = str(e)
    finally:
        state["running"] = False


def render_standalone_html(title: str, users: list[dict], shortlist_ids: list[int], clicked_ids: list[int] | None = None) -> str:
    payload_json = json.dumps(users, ensure_ascii=False).replace("</", "<\\/")
    short_json = json.dumps(list(dict.fromkeys(shortlist_ids)))
    clk_json = json.dumps(list(dict.fromkeys(clicked_ids or [])))
    safe_title = re.sub(r"[<>]", "", title or "Scraped Members")
    return f"""<!DOCTYPE html><html><head><meta name="viewport" content="width=device-width, initial-scale=1"><title>{safe_title}</title><style>body{{font-family:sans-serif;background:#0f0f0f;color:#eee;padding:10px;text-align:center}}.panel{{background:#1b1b1b;padding:10px;border-radius:12px;margin-bottom:10px;border:1px solid #333}}.btn{{display:flex;justify-content:space-between;width:96%;padding:10px;margin:6px auto;background:#242424;color:#ff9800;border:2px solid #ff9800;border-radius:8px;font-weight:bold;text-decoration:none}}.clicked{{opacity:.3;filter:grayscale(1)}}.hidden{{display:none}}</style></head><body><div class="panel"><b>{safe_title}</b><div style="margin-top:8px"><button onclick="document.getElementById('ac').classList.toggle('hidden')">⚡ Autoclicker</button> <button onclick="clicked.clear();localStorage.setItem('dl_clk','[]');render()">Restore</button></div></div><div id="ac" class="panel hidden">Delay s: <input id="d" type="number" value="5" style="width:60px"> <button onclick="startAC()">Start</button> <button onclick="clearInterval(t)">Stop</button><div id="st"></div></div><div id="list"></div><script>const USERS={payload_json};let clicked=new Set(JSON.parse(localStorage.getItem('dl_clk')||'null')||{clk_json}),t=null;function openU(u){{clicked.add(u.id);localStorage.setItem('dl_clk',JSON.stringify([...clicked]));render();location.href=u.username?`tg://resolve?domain=${{u.username}}`:`tg://openmessage?user_id=${{u.id}}`;}}function startAC(){{clearInterval(t);const d=(Number(document.getElementById('d').value)||5)*1000;const step=()=>{{const n=USERS.find(u=>!clicked.has(u.id));if(!n){{clearInterval(t);return;}}document.getElementById('st').innerText=n.username||n.name;openU(n);}};step();t=setInterval(step,d);}}function render(){{const b=document.getElementById('list');b.innerHTML='';USERS.forEach((u,i)=>{{const a=document.createElement('a');a.className='btn'+(clicked.has(u.id)?' clicked':'');a.href='javascript:void(0)';a.innerHTML=`<span>${{i+1}}. ${{u.username?'@'+u.username:u.name}}</span><span>${{u.msg_count||1}} msg</span>`;a.onclick=()=>{{if(clicked.has(u.id))clicked.delete(u.id);else openU(u);render();}};b.appendChild(a);}});}}render();</script></body></html>"""


# --- ROUTES ---

@app.get("/", response_class=HTMLResponse)
async def home():
    if not INDEX_FILE.is_file():
        raise HTTPException(status_code=404, detail="templates/index.html not found")
    return FileResponse(INDEX_FILE)

@app.get("/api/auth/status")
async def auth_status(authorization: str = Header(default=""), x_app_token: str = Header(default="")):
    cfg = get_auth_config()
    api_cfg = get_api_config()
    token = x_app_token.strip() or (authorization[7:].strip() if authorization.lower().startswith("bearer ") else "")
    enabled = bool(cfg.get("enabled"))
    return {"password_enabled": enabled, "authenticated": (not enabled) or is_token_valid(token), "api_configured": bool(api_cfg.get("api_id") and api_cfg.get("api_hash")), "api_id": api_cfg.get("api_id") or "", "gemini_configured": bool(api_cfg.get("gemini_api_key")), "gemini_model": api_cfg.get("gemini_model") or "gemini-helium", "postgres_connected": bool(DATABASE_URL and HAS_PSYCOPG2)}

@app.post("/api/auth/unlock")
async def auth_unlock(req: AuthUnlockRequest):
    cfg = get_auth_config()
    if not cfg.get("enabled"):
        t = secrets.token_hex(24); ACTIVE_TOKENS[t] = time.time() + 86400 * 30
        return {"token": t, "password_enabled": False}
    if not verify_password(req.password, cfg.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Wrong password")
    t = secrets.token_hex(24); ACTIVE_TOKENS[t] = time.time() + 86400 * 30
    return {"token": t, "password_enabled": True}

@app.post("/api/auth/update", dependencies=[Depends(require_auth)])
async def auth_update(req: AuthUpdateRequest):
    cfg = get_auth_config()
    if cfg.get("enabled") and not verify_password(req.current_password, cfg.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Current password incorrect")
    if req.enabled and len(req.new_password) < 4:
        raise HTTPException(status_code=400, detail="New password must be >= 4 chars")
    cfg = {"enabled": True, "password_hash": hash_password(req.new_password)} if req.enabled else {"enabled": False, "password_hash": ""}
    kv_set("auth_config", cfg); ACTIVE_TOKENS.clear()
    t = secrets.token_hex(24); ACTIVE_TOKENS[t] = time.time() + 86400 * 30
    return {"password_enabled": cfg["enabled"], "token": t}

@app.post("/api/config/api", dependencies=[Depends(require_auth)])
async def save_api_settings(req: ApiConfigRequest):
    if req.api_id <= 0 or not req.api_hash.strip():
        raise HTTPException(status_code=400, detail="Valid Telegram API ID and Hash required")
    existing = get_api_config()
    gem_key = req.gemini_api_key.strip() or existing.get("gemini_api_key", "")
    model = req.gemini_model.strip() or existing.get("gemini_model") or "gemini-helium"
    gemini_ok, gemini_msg = False, "Gemini key not set"
    if gem_key:
        gemini_ok, gemini_msg = await test_gemini_key(gem_key, model)
        if not gemini_ok:
            raise HTTPException(status_code=400, detail=gemini_msg)
    cfg = {"api_id": int(req.api_id), "api_hash": req.api_hash.strip(), "gemini_api_key": gem_key, "gemini_model": model}
    kv_set("api_config", cfg)
    return {"saved": True, "gemini_ok": gemini_ok, "gemini_message": gemini_msg}

@app.post("/api/config/test-gemini", dependencies=[Depends(require_auth)])
async def api_test_gemini():
    cfg = get_api_config()
    ok, msg = await test_gemini_key(cfg.get("gemini_api_key", ""), cfg.get("gemini_model") or "gemini-helium")
    return {"ok": ok, "message": msg}

# Per-account personas
@app.get("/api/personas/{account_id}", dependencies=[Depends(require_auth)])
async def list_personas(account_id: str):
    return {"personas": get_account_personas(account_id)}

@app.post("/api/personas/{account_id}", dependencies=[Depends(require_auth)])
async def upsert_persona(account_id: str, req: PersonaModel):
    personas = get_account_personas(account_id)
    pid = req.id.strip() or f"p_{secrets.token_hex(4)}"
    entry = {"id": pid, "name": req.name.strip() or "Unnamed", "gender": req.gender.strip() or "unspecified", "age": req.age.strip(), "country": req.country.strip(), "bio": req.bio.strip(), "behaviour": req.behaviour.strip() or "friendly", "system_prompt": req.system_prompt.strip()}
    personas = [p for p in personas if p["id"] != pid]
    personas.append(entry)
    save_account_personas(account_id, personas)
    return {"persona": entry, "personas": personas}

@app.delete("/api/personas/{account_id}/{pid}", dependencies=[Depends(require_auth)])
async def delete_persona(account_id: str, pid: str):
    personas = [p for p in get_account_personas(account_id) if p["id"] != pid]
    save_account_personas(account_id, personas)
    return {"personas": personas}

# Accounts
@app.get("/api/accounts", dependencies=[Depends(require_auth)])
async def list_accounts():
    return {"accounts": [{"id": a["id"], "label": a.get("real_name") or a.get("label") or a.get("phone") or a["id"], "username": a.get("username", ""), "phone": a.get("phone", "")} for a in get_accounts()]}

@app.post("/api/accounts/add-session", dependencies=[Depends(require_auth)])
async def add_account_session(req: StringAccountRequest):
    api_cfg = get_api_config()
    api_id, api_hash = int(api_cfg.get("api_id") or 0), api_cfg.get("api_hash") or ""
    if not api_id or not api_hash:
        raise HTTPException(status_code=400, detail="Set API ID & Hash first.")
    client = TelegramClient(StringSession(req.session.strip()), api_id, api_hash)
    await client.connect()
    try:
        me = await client.get_me()
        real_name = f"{me.first_name or ''} {me.last_name or ''}".strip() or req.label.strip() or f"ID {me.id}"
        accs = [a for a in kv_get("accounts", []) if a["id"] != f"acc_{me.id}"]
        accs.append({"id": f"acc_{me.id}", "label": real_name, "real_name": real_name, "username": me.username or "", "phone": me.phone or "", "api_id": api_id, "api_hash": api_hash, "session": req.session.strip()})
        kv_set("accounts", accs)
        return {"id": f"acc_{me.id}", "label": real_name}
    finally:
        await client.disconnect()

@app.post("/api/accounts/send-code", dependencies=[Depends(require_auth)])
async def send_code(req: SendCodeRequest):
    api_cfg = get_api_config()
    api_id, api_hash = int(api_cfg.get("api_id") or 0), api_cfg.get("api_hash") or ""
    client = TelegramClient(StringSession(), api_id, api_hash)
    await client.connect()
    try:
        sent = await client.send_code_request(req.phone.strip())
        lid = secrets.token_hex(8)
        PENDING_LOGINS[lid] = {"client": client, "api_id": api_id, "api_hash": api_hash, "phone": req.phone.strip(), "phone_code_hash": sent.phone_code_hash, "created": time.time()}
        return {"login_id": lid}
    except Exception as e:
        await client.disconnect()
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/accounts/sign-in", dependencies=[Depends(require_auth)])
async def sign_in_account(req: SignInRequest):
    pending = PENDING_LOGINS.get(req.login_id)
    if not pending:
        raise HTTPException(status_code=404, detail="Session expired")
    client = pending["client"]
    try:
        try:
            await client.sign_in(phone=pending["phone"], code=req.code.strip(), phone_code_hash=pending["phone_code_hash"])
        except SessionPasswordNeededError:
            if not req.password:
                raise HTTPException(status_code=400, detail="2FA password required")
            await client.sign_in(password=req.password)
        me = await client.get_me()
        real_name = f"{me.first_name or ''} {me.last_name or ''}".strip() or pending["phone"]
        accs = [a for a in kv_get("accounts", []) if a["id"] != f"acc_{me.id}"]
        accs.append({"id": f"acc_{me.id}", "label": real_name, "real_name": real_name, "username": me.username or "", "phone": me.phone or pending["phone"], "api_id": pending["api_id"], "api_hash": pending["api_hash"], "session": client.session.save()})
        kv_set("accounts", accs)
        PENDING_LOGINS.pop(req.login_id, None)
        await client.disconnect()
        return {"id": f"acc_{me.id}", "label": real_name}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.delete("/api/accounts/{account_id}", dependencies=[Depends(require_auth)])
async def logout_account(account_id: str):
    kv_set("accounts", [a for a in kv_get("accounts", []) if a["id"] != account_id])
    return {"deleted": account_id}

# Direct DM & Auto-Send
@app.post("/api/dm/send", dependencies=[Depends(require_auth)])
async def send_direct_dm(req: DirectSendRequest):
    acc = get_account_or_404(req.account_id)
    raw = req.target.strip()
    dest = int(raw) if raw.lstrip("-").isdigit() else (raw if raw.startswith("@") else f"@{raw}")
    msg = resolve_spintax(req.message.strip())
    async with make_client(acc) as client:
        await client.send_message(dest, msg)
    return {"sent": True, "target": str(dest)}

@app.get("/api/autosend/status", dependencies=[Depends(require_auth)])
async def autosend_status(): return AUTO_SEND_STATE

@app.post("/api/autosend/start", dependencies=[Depends(require_auth)])
async def autosend_start(req: AutoSendStartRequest):
    global AUTO_SEND_TASK
    if AUTO_SEND_STATE["running"]: raise HTTPException(status_code=400, detail="Already running")
    AUTO_SEND_TASK = asyncio.create_task(run_auto_send_worker(req))
    return {"started": True}

@app.post("/api/autosend/pause", dependencies=[Depends(require_auth)])
async def autosend_pause():
    AUTO_SEND_STATE["paused"] = not AUTO_SEND_STATE["paused"]
    return {"paused": AUTO_SEND_STATE["paused"]}

@app.post("/api/autosend/stop", dependencies=[Depends(require_auth)])
async def autosend_stop():
    AUTO_SEND_STATE["stop_requested"] = True
    return {"stopping": True}

# AI Config, Status & Per-Account Logs
@app.get("/api/ai/account/{account_id}/config", dependencies=[Depends(require_auth)])
async def api_get_acc_ai_cfg(account_id: str): return get_account_ai_config(account_id)

@app.post("/api/ai/account/{account_id}/config", dependencies=[Depends(require_auth)])
async def api_save_acc_ai_cfg(account_id: str, req: AccountAiConfigUpdate):
    save_account_ai_config(account_id, req.model_dump())
    return {"saved": True}

@app.get("/api/ai/status", dependencies=[Depends(require_auth)])
async def api_all_ai_status(): return {"states": AI_ACCOUNT_STATES}

@app.get("/api/ai/logs/{account_id}", dependencies=[Depends(require_auth)])
async def api_get_ai_logs(account_id: str):
    return {"logs": kv_get("account_ai_logs", {}).get(account_id, [])}

@app.post("/api/ai/logs/{account_id}/{log_id}/star", dependencies=[Depends(require_auth)])
async def api_star_ai_log(account_id: str, log_id: str):
    all_logs = kv_get("account_ai_logs", {})
    logs = all_logs.get(account_id, [])
    for l in logs:
        if l.get("id") == log_id:
            l["starred"] = not bool(l.get("starred"))
            break
    all_logs[account_id] = logs
    kv_set("account_ai_logs", all_logs)
    return {"ok": True}

@app.get("/api/ai/logs/{account_id}/export-csv", dependencies=[Depends(require_auth)])
async def api_export_ai_logs_csv(account_id: str):
    logs = kv_get("account_ai_logs", {}).get(account_id, [])
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["time", "type", "where", "user", "user_id", "persona", "style", "starred", "incoming", "reply", "status", "error"])
    for l in logs:
        w.writerow([l.get("time"), l.get("type"), l.get("where"), l.get("user"), l.get("user_id"), l.get("persona"), l.get("style"), l.get("starred"), l.get("incoming"), l.get("reply"), l.get("status"), l.get("error")])
    return Response(content=buf.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="ai_logs_{account_id}.csv"'})

@app.delete("/api/ai/logs/{account_id}", dependencies=[Depends(require_auth)])
async def api_clear_ai_logs(account_id: str):
    all_logs = kv_get("account_ai_logs", {})
    all_logs[account_id] = []
    kv_set("account_ai_logs", all_logs)
    return {"cleared": True}

@app.post("/api/ai/start", dependencies=[Depends(require_auth)])
async def api_start_ai(req: AiStartRequest):
    if req.account_id in AI_ACCOUNT_STATES and AI_ACCOUNT_STATES[req.account_id].get("running"):
        raise HTTPException(status_code=400, detail="AI already running")
    dur = req.duration_minutes or int(get_account_ai_config(req.account_id).get("duration_minutes", 60))
    AI_ACCOUNT_TASKS[req.account_id] = asyncio.create_task(run_ai_reply_worker(req.account_id, dur))
    return {"started": True}

@app.post("/api/ai/stop/{account_id}", dependencies=[Depends(require_auth)])
async def api_stop_ai(account_id: str):
    if account_id in AI_ACCOUNT_STATES: AI_ACCOUNT_STATES[account_id]["stop_requested"] = True
    return {"stopping": True}

# Groups, Scrape & Per-Account Archives
@app.get("/api/groups/{account_id}", dependencies=[Depends(require_auth)])
async def list_groups(account_id: str):
    acc = get_account_or_404(account_id)
    async with make_client(acc) as client:
        result = await client(GetDialogsRequest(offset_date=None, offset_id=0, offset_peer=InputPeerEmpty(), limit=200, hash=0))
        return {"groups": [{"id": c.id, "access_hash": getattr(c, "access_hash", None), "title": c.title} for c in result.chats if getattr(c, "megagroup", False)]}

@app.post("/api/scrape", dependencies=[Depends(require_auth)])
async def scrape_groups(payload: ScrapeRequest):
    acc = get_account_or_404(payload.account_id)
    all_members, errors = {}, []
    cache = kv_get("group_members_cache", {})
    async with make_client(acc) as client:
        me = await client.get_me()
        dialogs = await client(GetDialogsRequest(offset_date=None, offset_id=0, offset_peer=InputPeerEmpty(), limit=200, hash=0))
        chat_map = {c.id: c for c in dialogs.chats if getattr(c, "megagroup", False)}
        for g in payload.groups:
            members, err = await fetch_group_members_set(client, me.id, chat_map, g.id, g.access_hash, days=payload.days)
            if err: errors.append(err)
            for uid, info in members.items():
                if uid not in all_members: all_members[uid] = info
                else:
                    all_members[uid]["msg_count"] += info["msg_count"]
                    if info["raw_date"] > all_members[uid]["raw_date"]:
                        all_members[uid]["raw_date"] = info["raw_date"]; all_members[uid]["last_msg_ts"] = info["last_msg_ts"]; all_members[uid]["time_ago"] = info["time_ago"]
        excluded_ids = set()
        if payload.exclude_group_id is not None:
            ex_key = str(payload.exclude_group_id)
            if ex_key in cache: excluded_ids = {int(x) for x in cache[ex_key].get("user_ids", [])}
            elif payload.scrape_exclude_if_missing:
                ex_m, ex_e = await fetch_group_members_set(client, me.id, chat_map, payload.exclude_group_id, payload.exclude_group_hash, days=None)
                if ex_e: errors.append(ex_e)
                excluded_ids = set(ex_m.keys())
                cache[ex_key] = {"user_ids": list(excluded_ids)}
                kv_set("group_members_cache", cache)
    if payload.dedupe_with_saved:
        for s in kv_get("saved_scrapes", []):
            if s.get("account_id") == payload.account_id:
                for u in s.get("users", []): excluded_ids.add(int(u["id"]))
    if excluded_ids: all_members = {k: v for k, v in all_members.items() if k not in excluded_ids}
    sorted_users = sorted(all_members.values(), key=lambda x: (x.get("msg_count", 1), x.get("last_seen_ts", 0)), reverse=True)
    for u in sorted_users: u.pop("raw_date", None)
    saves = kv_get("saved_scrapes", [])
    save_id = f"save_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    title = payload.save_name.strip() or f"{acc.get('real_name','Acc')} - {payload.days}d ({len(sorted_users)})"
    saves.insert(0, {"id": save_id, "title": title, "account_id": payload.account_id, "days": payload.days, "created_at": datetime.now(timezone.utc).isoformat(), "shortlist_ids": [], "clicked_ids": [], "notes": {}, "users": sorted_users})
    kv_set("saved_scrapes", saves)
    return {"save_id": save_id, "title": title, "errors": errors, "sections": split_sections(sorted_users, []), "shortlist_ids": [], "clicked_ids": [], "notes": {}}

@app.get("/api/saves", dependencies=[Depends(require_auth)])
async def list_saves(account_id: str = ""):
    saves = kv_get("saved_scrapes", [])
    if account_id:
        saves = [s for s in saves if s.get("account_id") == account_id]
    return {"saves": [{"id": s["id"], "title": s["title"], "account_id": s.get("account_id", ""), "created_at": s["created_at"], "total": len(s.get("users", [])), "clicked_count": len(s.get("clicked_ids", []))} for s in saves]}

@app.get("/api/saves/{save_id}", dependencies=[Depends(require_auth)])
async def get_save(save_id: str):
    for s in kv_get("saved_scrapes", []):
        if s["id"] == save_id:
            return {"id": s["id"], "title": s["title"], "shortlist_ids": s.get("shortlist_ids", []), "clicked_ids": s.get("clicked_ids", []), "notes": s.get("notes", {}), "sections": split_sections(s.get("users", []), s.get("shortlist_ids", []))}
    raise HTTPException(status_code=404, detail="Not found")

@app.patch("/api/saves/{save_id}/rename", dependencies=[Depends(require_auth)])
async def rename_save(save_id: str, req: RenameSaveRequest):
    saves = kv_get("saved_scrapes", [])
    for s in saves:
        if s["id"] == save_id: s["title"] = req.title.strip() or s["title"]; kv_set("saved_scrapes", saves); return {"ok": True}
    raise HTTPException(status_code=404, detail="Not found")

@app.delete("/api/saves/{save_id}", dependencies=[Depends(require_auth)])
async def delete_save(save_id: str):
    kv_set("saved_scrapes", [s for s in kv_get("saved_scrapes", []) if s["id"] != save_id]); return {"deleted": save_id}

@app.post("/api/saves/{save_id}/sync-state", dependencies=[Depends(require_auth)])
async def sync_save_state(save_id: str, req: SyncStateRequest):
    saves = kv_get("saved_scrapes", [])
    for s in saves:
        if s["id"] == save_id:
            if req.clicked_ids is not None: s["clicked_ids"] = list(dict.fromkeys(int(x) for x in req.clicked_ids))
            if req.shortlist_ids is not None: s["shortlist_ids"] = list(dict.fromkeys(int(x) for x in req.shortlist_ids))
            kv_set("saved_scrapes", saves); return {"ok": True}
    raise HTTPException(status_code=404, detail="Not found")

@app.post("/api/saves/{save_id}/note", dependencies=[Depends(require_auth)])
async def save_user_note(save_id: str, req: NoteRequest):
    saves = kv_get("saved_scrapes", [])
    for s in saves:
        if s["id"] == save_id:
            notes = s.setdefault("notes", {})
            if req.note.strip(): notes[str(req.uid)] = req.note.strip()
            else: notes.pop(str(req.uid), None)
            kv_set("saved_scrapes", saves); return {"notes": notes}
    raise HTTPException(status_code=404, detail="Not found")

@app.post("/api/saves/merge", dependencies=[Depends(require_auth)])
async def merge_saves(req: MergeSavesRequest):
    saves = kv_get("saved_scrapes", [])
    merged, acc_id = {}, "merged"
    for s in saves:
        if s["id"] in req.save_ids:
            acc_id = s.get("account_id", acc_id)
            for u in s.get("users", []):
                uid = int(u["id"])
                if uid not in merged: merged[uid] = dict(u)
                else: merged[uid]["msg_count"] = merged[uid].get("msg_count", 1) + u.get("msg_count", 1)
    users = sorted(merged.values(), key=lambda x: (x.get("msg_count", 1), x.get("last_seen_ts", 0)), reverse=True)
    nid = f"merge_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    saves.insert(0, {"id": nid, "title": req.title.strip() or f"Merged ({len(users)})", "account_id": acc_id, "created_at": datetime.now(timezone.utc).isoformat(), "shortlist_ids": [], "clicked_ids": [], "notes": {}, "users": users})
    kv_set("saved_scrapes", saves); return {"id": nid}

@app.post("/api/saves/shortlist-copy", dependencies=[Depends(require_auth)])
async def create_shortlist_save(req: ShortlistSaveRequest):
    saves = kv_get("saved_scrapes", [])
    source = next((s for s in saves if s["id"] == req.source_save_id), None)
    if not source: raise HTTPException(status_code=404, detail="Not found")
    wanted = set(int(x) for x in req.user_ids)
    filtered = [u for u in source.get("users", []) if int(u["id"]) in wanted]
    nid = f"short_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    saves.insert(0, {"id": nid, "title": req.title.strip() or f"Shortlist - {source['title']} ({len(filtered)})", "account_id": source.get("account_id", ""), "created_at": datetime.now(timezone.utc).isoformat(), "shortlist_ids": [int(u["id"]) for u in filtered], "clicked_ids": [], "notes": source.get("notes", {}), "users": filtered})
    kv_set("saved_scrapes", saves); return {"id": nid}

@app.post("/api/saves/{save_id}/remove-filtered", dependencies=[Depends(require_auth)])
async def remove_filtered_users(save_id: str, req: FilterRemoveRequest):
    saves = kv_get("saved_scrapes", [])
    for s in saves:
        if s["id"] == save_id:
            rem = set(int(x) for x in req.remove_ids)
            s["users"] = [u for u in s.get("users", []) if int(u["id"]) not in rem]
            s["shortlist_ids"] = [x for x in s.get("shortlist_ids", []) if int(x) not in rem]
            s["clicked_ids"] = [x for x in s.get("clicked_ids", []) if int(x) not in rem]
            kv_set("saved_scrapes", saves)
            return {"remaining": len(s["users"]), "sections": split_sections(s["users"], s["shortlist_ids"])}
    raise HTTPException(status_code=404, detail="Not found")

@app.get("/api/saves/{save_id}/download-html", dependencies=[Depends(require_auth)])
async def download_save_html(save_id: str, section: str = "all"):
    rec = next((s for s in kv_get("saved_scrapes", []) if s["id"] == save_id), None)
    if not rec: raise HTTPException(status_code=404, detail="Not found")
    chosen = split_sections(rec.get("users", []), rec.get("shortlist_ids", [])).get(section, rec.get("users", []))
    return Response(content=render_standalone_html(f"{rec['title']} [{section}]", chosen, rec.get("shortlist_ids", []), rec.get("clicked_ids", [])), media_type="text/html; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="tg_{section}.html"'})

@app.get("/api/saves/{save_id}/download-csv", dependencies=[Depends(require_auth)])
async def download_save_csv(save_id: str, section: str = "all"):
    rec = next((s for s in kv_get("saved_scrapes", []) if s["id"] == save_id), None)
    if not rec: raise HTTPException(status_code=404, detail="Not found")
    chosen = split_sections(rec.get("users", []), rec.get("shortlist_ids", [])).get(section, rec.get("users", []))
    buf = io.StringIO(); w = csv.writer(buf); w.writerow(["id", "name", "username", "is_premium", "msg_count", "last_seen"])
    for u in chosen: w.writerow([u.get("id"), u.get("name"), u.get("username") or "", u.get("is_premium", False), u.get("msg_count", 1), u.get("last_seen", "")])
    return Response(content=buf.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="tg_{section}.csv"'})

@app.get("/api/saves/{save_id}/download-txt", dependencies=[Depends(require_auth)])
async def download_save_txt(save_id: str, section: str = "usernames"):
    rec = next((s for s in kv_get("saved_scrapes", []) if s["id"] == save_id), None)
    if not rec: raise HTTPException(status_code=404, detail="Not found")
    chosen = split_sections(rec.get("users", []), rec.get("shortlist_ids", [])).get(section, rec.get("users", []))
    return Response(content="\n".join(f"@{u['username']}" if u.get("username") else str(u["id"]) for u in chosen), media_type="text/plain; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="tg_{section}.txt"'})

@app.get("/api/backup/export", dependencies=[Depends(require_auth)])
async def export_backup():
    bundle = {"api_config": get_api_config(), "account_personas": kv_get("account_personas", {}), "account_ai_configs": kv_get("account_ai_configs", {}), "account_ai_logs": kv_get("account_ai_logs", {}), "accounts": kv_get("accounts", []), "saved_scrapes": kv_get("saved_scrapes", []), "exported_at": datetime.now(timezone.utc).isoformat()}
    return Response(content=json.dumps(bundle, ensure_ascii=False, indent=2), media_type="application/json", headers={"Content-Disposition": 'attachment; filename="tg_scraper_backup_v7.json"'})

@app.post("/api/backup/import", dependencies=[Depends(require_auth)])
async def import_backup(req: BackupImportRequest):
    b = req.bundle or {}
    for k in ("account_personas", "account_ai_configs", "account_ai_logs", "accounts", "saved_scrapes"):
        if k in b:
            kv_set(k, b[k])
    return {"imported": True}
