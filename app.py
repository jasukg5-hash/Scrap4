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
from telethon.tl.functions.messages import GetDialogsRequest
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

# Optional PostgreSQL persistence (Supabase / Render Postgres)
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

app = FastAPI(title="TG Scraper Pro v4")

PENDING_LOGINS: dict[str, dict] = {}
ACTIVE_TOKENS: dict[str, float] = {}

# Background task states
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

AI_REPLY_STATE = {
    "running": False,
    "stop_requested": False,
    "account_id": "",
    "ends_at": 0,
    "replies_sent": 0,
    "group_msgs_sent": 0,
    "logs": [],
}
AI_REPLY_TASK: asyncio.Task | None = None


# --- STORAGE LAYER (PostgreSQL if DATABASE_URL is set, else local JSON) ---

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
        cfg = {"api_id": ENV_API_ID, "api_hash": ENV_API_HASH}
        if ENV_API_ID and ENV_API_HASH:
            kv_set("api_config", cfg)
    return cfg


def get_ai_config() -> dict:
    return kv_get("ai_config", {
        "gemini_api_key": "",
        "model": "gemini-2.5-flash",
        "default_style": "friendly",
        "mode": "ai",  # "ai" | "fixed"
        "fixed_messages": [
            "Hey! Join my global chatting group here: https://t.me/global_chattinghub",
            "We practice English, Russian & Chinese daily — come say hi: https://t.me/global_chattinghub",
        ],
        "fixed_delay_sec": 8,
        "reply_in_groups": False,
        "force_group_talk": False,
        "force_group_ids": [],
        "force_group_interval_sec": 120,
        "reply_random_group_msg": False,
        "duration_minutes": 30,
        "custom_system_prompt": "",
        "user_style_overrides": {},  # {"username_or_id": "romantic" | "funny" | "sarcastic" | "friendly" | "roast"}
    })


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
    """Resolve {Hi|Hello|Hey} spintax variations."""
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
    client: TelegramClient,
    me_id: int,
    chat_map: dict[int, object],
    gid: int,
    access_hash: int | None = None,
    days: int | None = None,
    max_messages: int = 25000,
) -> tuple[dict[int, dict], str | None]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=days) if days else None
    members: dict[int, dict] = {}
    try:
        chat = chat_map.get(gid)
        if chat is not None:
            entity = chat
        elif access_hash is not None:
            entity = InputPeerChannel(gid, access_hash)
        else:
            entity = await client.get_entity(PeerChannel(gid))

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
                    "id": uid,
                    "name": full_name,
                    "username": sender.username,
                    "is_premium": bool(getattr(sender, "premium", False)),
                    "has_photo": bool(sender.photo),
                    "msg_count": 1,
                    "groups": [group_title],
                    "raw_date": message.date,
                    "last_msg_ts": int(message.date.timestamp()),
                    "time_ago": format_time_ago(message.date),
                    "last_seen": ls_label,
                    "last_seen_ts": ls_ts,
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


# --- AI GENERATION HELPER (GEMINI API) ---

STYLE_PROMPTS = {
    "friendly": "Reply in a warm, friendly, casual, concise human tone (1-2 short sentences).",
    "funny": "Reply with witty, lighthearted humor in 1-2 short sentences.",
    "romantic": "Reply in a sweet, playful, lightly romantic tone (1-2 short sentences, respectful).",
    "sarcastic": "Reply in a clever, playful sarcastic tone (1-2 short sentences, not hateful).",
    "roast": "Reply with a cheeky, lighthearted playful roast (1-2 short sentences, no slurs or hate).",
    "group_promo": "Reply naturally and casually invite them to join the global chatting group https://t.me/global_chattinghub.",
}


async def generate_ai_reply(user_text: str, sender_name: str, style: str, ai_cfg: dict) -> str:
    api_key = (ai_cfg.get("gemini_api_key") or "").strip()
    if not api_key:
        # Fallback if no API key provided
        fixed = ai_cfg.get("fixed_messages") or ["Hey! Thanks for texting."]
        return resolve_spintax(random.choice(fixed))

    model = ai_cfg.get("model") or "gemini-2.5-flash"
    style_desc = STYLE_PROMPTS.get(style, STYLE_PROMPTS["friendly"])
    custom = (ai_cfg.get("custom_system_prompt") or "").strip()
    sys_prompt = f"You are chatting on Telegram. {style_desc} {custom}".strip()
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    payload = {
        "system_instruction": {"parts": [{"text": sys_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": f"{sender_name}: {user_text}"}]}],
        "generationConfig": {"temperature": 0.85, "maxOutputTokens": 120},
    }
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            res = await client.post(url, json=payload)
            if res.status_code == 200:
                data = res.json()
                cands = data.get("candidates", [])
                if cands:
                    parts = cands[0].get("content", {}).get("parts", [])
                    if parts and parts[0].get("text"):
                        return parts[0]["text"].strip()
    except Exception as e:
        print(f"AI error: {e}")
    return f"Hey {sender_name}! Good to hear from you."


# --- PYDANTIC MODELS ---

class AuthUnlockRequest(BaseModel):
    password: str = ""


class AuthUpdateRequest(BaseModel):
    enabled: bool
    current_password: str = ""
    new_password: str = ""


class ApiConfigRequest(BaseModel):
    api_id: int
    api_hash: str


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
    target: str  # @username or numeric user ID
    message: str


class AutoSendStartRequest(BaseModel):
    account_id: str
    targets: list[dict] = Field(..., min_length=1)  # [{id, username, name}]
    messages: list[str] = Field(..., min_length=1)
    rotate: bool = True
    delay_min: int = Field(default=60, ge=3, le=3600)
    delay_max: int = Field(default=120, ge=3, le=3600)
    daily_limit: int = Field(default=25, ge=1, le=200)
    skip_already_sent: bool = True
    stop_after_fails: int = Field(default=4, ge=1, le=20)


class AiConfigUpdateRequest(BaseModel):
    gemini_api_key: str = ""
    model: str = "gemini-2.5-flash"
    default_style: str = "friendly"
    mode: Literal["ai", "fixed"] = "ai"
    fixed_messages: list[str] = Field(default_factory=list)
    fixed_delay_sec: int = Field(default=8, ge=1, le=600)
    reply_in_groups: bool = False
    force_group_talk: bool = False
    force_group_ids: list[int] = Field(default_factory=list)
    force_group_interval_sec: int = Field(default=120, ge=15, le=7200)
    reply_random_group_msg: bool = False
    duration_minutes: int = Field(default=30, ge=1, le=1440)
    custom_system_prompt: str = ""
    user_style_overrides: dict[str, str] = Field(default_factory=dict)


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


# --- BACKGROUND AUTO-SENDER WORKER ---

async def run_auto_send_worker(req: AutoSendStartRequest):
    acc = get_account_or_404(req.account_id)
    sent_history: list[int] = kv_get("sent_history", [])
    sent_set = set(int(x) for x in sent_history)
    consec_fails = 0

    AUTO_SEND_STATE.update({
        "running": True,
        "stop_requested": False,
        "paused": False,
        "account_id": req.account_id,
        "total": min(len(req.targets), req.daily_limit),
        "done": 0,
        "sent": 0,
        "failed": 0,
        "skipped": 0,
        "current_target": "",
        "logs": [],
        "started_at": datetime.now(timezone.utc).isoformat(),
    })
    _append_log(AUTO_SEND_STATE, f"Started auto-send with {acc.get('real_name', acc['id'])}")

    try:
        async with make_client(acc) as client:
            for idx, target in enumerate(req.targets):
                if AUTO_SEND_STATE["stop_requested"]:
                    _append_log(AUTO_SEND_STATE, "Stopped by user.")
                    break
                if AUTO_SEND_STATE["sent"] >= req.daily_limit:
                    _append_log(AUTO_SEND_STATE, f"Reached daily limit ({req.daily_limit}). Stopping.")
                    break
                while AUTO_SEND_STATE["paused"] and not AUTO_SEND_STATE["stop_requested"]:
                    await asyncio.sleep(1)

                uid = int(target.get("id") or 0)
                uname = target.get("username")
                label = f"@{uname}" if uname else (target.get("name") or str(uid))
                AUTO_SEND_STATE["current_target"] = label

                if req.skip_already_sent and uid and uid in sent_set:
                    AUTO_SEND_STATE["skipped"] += 1
                    AUTO_SEND_STATE["done"] += 1
                    _append_log(AUTO_SEND_STATE, f"SKIP {label} (already sent)")
                    continue

                raw_msg = req.messages[idx % len(req.messages)] if req.rotate else req.messages[0]
                text = apply_vars(raw_msg, target)
                dest = f"@{uname}" if uname else uid

                try:
                    await client.send_message(dest, text)
                    AUTO_SEND_STATE["sent"] += 1
                    AUTO_SEND_STATE["done"] += 1
                    consec_fails = 0
                    if uid:
                        sent_set.add(uid)
                        sent_history.append(uid)
                        kv_set("sent_history", list(dict.fromkeys(sent_history))[-5000:])
                    _append_log(AUTO_SEND_STATE, f"SENT -> {label}")
                except FloodWaitError as fe:
                    AUTO_SEND_STATE["failed"] += 1
                    AUTO_SEND_STATE["done"] += 1
                    _append_log(AUTO_SEND_STATE, f"FLOODWAIT {fe.seconds}s on {label} — stopping for safety")
                    break
                except (PeerFloodError, UserPrivacyRestrictedError) as pe:
                    AUTO_SEND_STATE["failed"] += 1
                    AUTO_SEND_STATE["done"] += 1
                    consec_fails += 1
                    _append_log(AUTO_SEND_STATE, f"FAIL {label}: {type(pe).__name__}")
                except Exception as e:
                    AUTO_SEND_STATE["failed"] += 1
                    AUTO_SEND_STATE["done"] += 1
                    consec_fails += 1
                    _append_log(AUTO_SEND_STATE, f"FAIL {label}: {e}")

                if consec_fails >= req.stop_after_fails:
                    _append_log(AUTO_SEND_STATE, f"Stopped after {consec_fails} consecutive failures.")
                    break

                if AUTO_SEND_STATE["sent"] < req.daily_limit and idx < len(req.targets) - 1:
                    d_min = min(req.delay_min, req.delay_max)
                    d_max = max(req.delay_min, req.delay_max)
                    wait_s = random.randint(d_min, d_max)
                    _append_log(AUTO_SEND_STATE, f"Waiting {wait_s}s before next...")
                    for _ in range(wait_s):
                        if AUTO_SEND_STATE["stop_requested"]:
                            break
                        await asyncio.sleep(1)
    except Exception as e:
        _append_log(AUTO_SEND_STATE, f"Fatal error: {e}")
    finally:
        AUTO_SEND_STATE["running"] = False
        AUTO_SEND_STATE["current_target"] = ""


# --- BACKGROUND AI AUTO-RESPONDER WORKER ---

async def run_ai_reply_worker(account_id: str, duration_minutes: int):
    acc = get_account_or_404(account_id)
    ai_cfg = get_ai_config()
    end_ts = time.time() + duration_minutes * 60
    fixed_idx = 0

    AI_REPLY_STATE.update({
        "running": True,
        "stop_requested": False,
        "account_id": account_id,
        "ends_at": int(end_ts),
        "replies_sent": 0,
        "group_msgs_sent": 0,
        "logs": [],
    })
    _append_log(AI_REPLY_STATE, f"AI Auto-Reply started for {duration_minutes}m ({acc.get('real_name', acc['id'])})")

    try:
        async with make_client(acc) as client:
            me = await client.get_me()
            overrides = {str(k).lower().lstrip("@"): v for k, v in (ai_cfg.get("user_style_overrides") or {}).items()}

            @client.on(events.NewMessage(incoming=True))
            async def handler(event):
                nonlocal fixed_idx
                if AI_REPLY_STATE["stop_requested"] or time.time() > end_ts:
                    return
                sender = await event.get_sender()
                if not isinstance(sender, User) or sender.bot or sender.id == me.id:
                    return

                is_group = event.is_group or event.is_channel
                if is_group:
                    if not ai_cfg.get("reply_in_groups"):
                        return
                    mentioned = event.mentioned or event.is_reply
                    if not mentioned and not ai_cfg.get("reply_random_group_msg"):
                        return
                    if not mentioned and ai_cfg.get("reply_random_group_msg") and random.random() > 0.25:
                        return

                text = (event.raw_text or "").strip()
                if not text:
                    return

                sname = f"{sender.first_name or ''}".strip() or "friend"
                uname_key = (sender.username or "").lower()
                uid_key = str(sender.id)
                style = overrides.get(uname_key) or overrides.get(uid_key) or ai_cfg.get("default_style", "friendly")

                if ai_cfg.get("mode") == "fixed":
                    fmsgs = ai_cfg.get("fixed_messages") or ["Hey! Join https://t.me/global_chattinghub"]
                    reply = resolve_spintax(fmsgs[fixed_idx % len(fmsgs)])
                    fixed_idx += 1
                    await asyncio.sleep(min(int(ai_cfg.get("fixed_delay_sec", 5)), 30))
                else:
                    reply = await generate_ai_reply(text, sname, style, ai_cfg)

                try:
                    await event.reply(reply)
                    AI_REPLY_STATE["replies_sent"] += 1
                    _append_log(AI_REPLY_STATE, f"Replied ({style}) to {sname}: {reply[:50]}")
                except Exception as e:
                    _append_log(AI_REPLY_STATE, f"Reply failed ({sname}): {e}")

            last_force_ts = 0.0
            while time.time() < end_ts and not AI_REPLY_STATE["stop_requested"]:
                if ai_cfg.get("force_group_talk") and ai_cfg.get("force_group_ids"):
                    interval = max(15, int(ai_cfg.get("force_group_interval_sec", 120)))
                    if time.time() - last_force_ts >= interval:
                        gid = random.choice(ai_cfg["force_group_ids"])
                        try:
                            prompt = "Start a casual, engaging one-sentence conversation starter for a friendly international chat group."
                            msg = await generate_ai_reply(prompt, "Group", ai_cfg.get("default_style", "friendly"), ai_cfg)
                            await client.send_message(PeerChannel(int(gid)), msg)
                            AI_REPLY_STATE["group_msgs_sent"] += 1
                            _append_log(AI_REPLY_STATE, f"Group talk -> {gid}: {msg[:50]}")
                        except Exception as e:
                            _append_log(AI_REPLY_STATE, f"Group talk error ({gid}): {e}")
                        last_force_ts = time.time()
                await asyncio.sleep(2)
    except Exception as e:
        _append_log(AI_REPLY_STATE, f"AI worker error: {e}")
    finally:
        AI_REPLY_STATE["running"] = False
        _append_log(AI_REPLY_STATE, "AI Auto-Reply stopped.")


# --- STANDALONE HTML EXPORT (WITH AUTOCLICKER + UNFADE + FILTERS) ---

def render_standalone_html(title: str, users: list[dict], shortlist_ids: list[int], clicked_ids: list[int] | None = None) -> str:
    payload_json = json.dumps(users, ensure_ascii=False).replace("</", "<\\/")
    short_json = json.dumps(list(dict.fromkeys(shortlist_ids)))
    clk_json = json.dumps(list(dict.fromkeys(clicked_ids or [])))
    safe_title = re.sub(r"[<>]", "", title or "Scraped Members")
    return f"""<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">
<title>{safe_title}</title>
<style>
  :root {{ --bg:#0f0f0f; --card:#1b1b1b; --txt:#eee; --acc:#ff9800; --bdr:#333; }}
  body.light {{ --bg:#f4f4f6; --card:#fff; --txt:#111; --acc:#e65100; --bdr:#ccc; }}
  body {{ font-family: sans-serif; background: var(--bg); color: var(--txt); padding: 10px; text-align: center; margin: 0; }}
  .panel {{ background: var(--card); padding: 10px; border-radius: 12px; margin-bottom: 10px; border: 1px solid var(--bdr); }}
  .sticky {{ position: sticky; top: 4px; z-index: 90; }}
  .hidden {{ display: none !important; }}
  .row {{ display: flex; gap: 6px; justify-content: center; flex-wrap: wrap; margin: 6px 0; align-items: center; }}
  input, select, button {{ padding: 8px 10px; border-radius: 6px; border: 1px solid #444; background: #262626; color: #fff; font-size: 13px; }}
  body.light input, body.light select {{ background:#fff; color:#111; border-color:#bbb; }}
  button {{ cursor: pointer; font-weight: bold; }}
  .primary {{ background: var(--acc); color: #000; border: none; }}
  .green {{ background: #4caf50; color: #fff; border: none; }}
  .red {{ background: #e53935; color: #fff; border: none; }}
  .tabs {{ display: flex; gap: 6px; justify-content: center; flex-wrap: wrap; margin: 8px 0; }}
  .tab-btn {{ background: var(--card); color: var(--acc); border: 1px solid var(--acc); }}
  .tab-btn.active {{ background: var(--acc); color: #000; }}
  .btn {{ display: flex; align-items: center; justify-content: space-between; width: 96%; padding: 10px 12px; margin: 6px auto; background: var(--card); color: var(--acc); text-decoration: none; border: 2px solid var(--acc); border-radius: 8px; font-size: 15px; font-weight: bold; box-sizing: border-box; gap: 6px; }}
  .btn.premium-card {{ border-color: #b388ff; color: #e1bee7; }}
  .btn.clicked {{ opacity: 0.30; filter: grayscale(1); border-color: #555 !important; }}
  .btn-text {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; text-align: left; flex: 1; }}
  .meta {{ font-size: 11px; color: #aaa; white-space: nowrap; }}
  .badge {{ background: #333; color: #ffd54f; border-radius: 4px; padding: 2px 5px; font-size: 10px; margin-left: 4px; }}
  .star.active {{ background: #ffd54f; color: #000; }}
  .bar {{ height: 6px; background: #333; border-radius: 4px; overflow: hidden; margin-top: 6px; }}
  .bar-fill {{ height: 100%; background: #4caf50; width: 0%; }}
</style>
</head>
<body>
<div class="panel">
  <b>{safe_title}</b>
  <div class="row">
    <button onclick="document.body.classList.toggle('light')">🌓</button>
    <button onclick="copyAllUsernames()">Copy @s</button>
    <button onclick="resetAllClicks()">Restore Fade</button>
    <button onclick="toggleEl('msgs_wrap')">Messages</button>
    <button class="green" onclick="toggleEl('auto_wrap')">⚡ Autoclicker</button>
  </div>
  <div class="bar"><div id="prog_fill" class="bar-fill"></div></div>
  <div id="prog_txt" style="font-size:11px;color:#aaa;margin-top:4px;"></div>
</div>

<div id="auto_wrap" class="panel hidden sticky">
  <div class="row">
    <label>Delay (sec): <input type="number" id="ac_delay" value="5" min="2" max="120" style="width:55px;"></label>
    <button id="ac_start_btn" class="green" onclick="startAutoclicker()">Start Auto-Open</button>
    <button class="red" onclick="stopAutoclicker()">Stop</button>
  </div>
  <div id="ac_status" style="font-size:12px;color:#ffd54f;">Copies message & opens next unclicked member DM automatically.</div>
</div>

<div id="msgs_wrap" class="panel hidden sticky">
  <div id="msgs"></div>
  <div class="row">
    <button onclick="addMsg()">+ Msg</button>
    <label><input type="checkbox" id="auto" checked> Auto-Rotate</label>
  </div>
</div>

<div class="panel sticky">
  <div class="row">
    <input id="search" placeholder="Search name/@user/id" oninput="render()" style="flex:1;min-width:130px;">
    <select id="sort_by" onchange="render()">
      <option value="msgs_desc">Sort: Most Messages</option>
      <option value="last_seen_desc">Sort: Last Seen</option>
      <option value="recent_msg">Sort: Latest Message</option>
      <option value="name_asc">Sort: Name A-Z</option>
    </select>
    <input type="number" id="min_msgs" value="1" min="1" style="width:55px;" onchange="render()">
  </div>
  <div class="row">
    <label><input type="checkbox" id="only_unclicked" onchange="render()"> Unclicked</label>
    <label><input type="checkbox" id="only_premium" onchange="render()"> Premium</label>
    <input type="number" id="jump_no" placeholder="No." style="width:55px;">
    <button class="primary" onclick="jump()">Jump</button>
  </div>
  <div class="tabs">
    <button class="tab-btn active" onclick="setTab('all', this)">All</button>
    <button class="tab-btn" onclick="setTab('premium', this)">Premium</button>
    <button class="tab-btn" onclick="setTab('usernames', this)">Usernames</button>
    <button class="tab-btn" onclick="setTab('ids_only', this)">IDs Only</button>
    <button class="tab-btn" onclick="setTab('shortlist', this)">Shortlist</button>
  </div>
</div>
<div id="list"></div>
<script>
const USERS = {payload_json};
let shortlist = new Set(JSON.parse(localStorage.getItem('dl_short') || 'null') || {short_json});
let clicked = new Set(JSON.parse(localStorage.getItem('dl_clk') || 'null') || {clk_json});
let messages = JSON.parse(localStorage.getItem('dl_msgs') || 'null') || ["heyy dear","hello buddy","hii brother","Hey! Saw you in the group, how are you?"];
let tab = 'all';
let acTimer = null;
function toggleEl(id){{document.getElementById(id).classList.toggle('hidden');}}
function esc(s){{return String(s||'').replace(/[&<>"']/g,m=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[m]));}}
function renderMsgs(){{const el=document.getElementById('msgs');el.innerHTML=messages.map((m,i)=>`<div class="row"><input style="flex:1" value="${{esc(m)}}" onchange="messages[${{i}}]=this.value;localStorage.setItem('dl_msgs',JSON.stringify(messages));"><button onclick="messages.splice(${{i}},1);localStorage.setItem('dl_msgs',JSON.stringify(messages));renderMsgs();">×</button></div>`).join('');}}
function addMsg(){{messages.push('');localStorage.setItem('dl_msgs',JSON.stringify(messages));renderMsgs();}}
function setTab(t,btn){{tab=t;document.querySelectorAll('.tab-btn').forEach(b=>b.classList.remove('active'));btn.classList.add('active');render();}}
function copyText(txt){{const ta=document.createElement('textarea');ta.value=txt;document.body.appendChild(ta);ta.select();document.execCommand('copy');document.body.removeChild(ta);}}
function getFiltered(){{
  const q=document.getElementById('search').value.toLowerCase().trim();
  const minM=Number(document.getElementById('min_msgs').value)||1;
  const onlyUn=document.getElementById('only_unclicked').checked;
  const onlyPr=document.getElementById('only_premium').checked;
  let items=USERS.filter(u=>{{
    if(tab==='premium'&&!u.is_premium)return false;
    if(tab==='usernames'&&!u.username)return false;
    if(tab==='ids_only'&&u.username)return false;
    if(tab==='shortlist'&&!shortlist.has(u.id))return false;
    if((u.msg_count||1)<minM)return false;
    if(onlyUn&&clicked.has(u.id))return false;
    if(onlyPr&&!u.is_premium)return false;
    if(q){{const s=`${{u.name||''}} @${{u.username||''}} ${{u.id}}`.toLowerCase();if(!s.includes(q))return false;}}
    return true;
  }});
  const sb=document.getElementById('sort_by').value;
  if(sb==='msgs_desc')items.sort((a,b)=>(b.msg_count||0)-(a.msg_count||0)||(b.last_seen_ts||0)-(a.last_seen_ts||0));
  else if(sb==='last_seen_desc')items.sort((a,b)=>(b.last_seen_ts||0)-(a.last_seen_ts||0));
  else if(sb==='recent_msg')items.sort((a,b)=>(b.last_msg_ts||0)-(a.last_msg_ts||0));
  else if(sb==='name_asc')items.sort((a,b)=>String(a.name||'').localeCompare(String(b.name||'')));
  return items;
}}
function openMember(u, idx){{
  const link=u.username?`tg://resolve?domain=${{u.username}}`:`tg://openmessage?user_id=${{u.id}}`;
  clicked.add(u.id);
  localStorage.setItem('dl_clk',JSON.stringify(Array.from(clicked)));
  const txt=document.getElementById('auto').checked&&messages.length?messages[idx%messages.length]:(messages[0]||'');
  copyText(txt);
  render();
  window.location.href=link;
}}
function startAutoclicker(){{
  stopAutoclicker();
  const delaySec=Math.max(2, Number(document.getElementById('ac_delay').value)||5);
  document.getElementById('ac_status').innerText=`Running every ${{delaySec}}s...`;
  const step=()=>{{
    const items=getFiltered();
    const nextIdx=items.findIndex(u=>!clicked.has(u.id));
    if(nextIdx===-1){{stopAutoclicker();document.getElementById('ac_status').innerText='All visible members opened!';return;}}
    const u=items[nextIdx];
    document.getElementById('ac_status').innerText=`Opening #${{nextIdx+1}}: ${{u.username?'@'+u.username:u.name}}`;
    openMember(u, nextIdx);
  }};
  step();
  acTimer=setInterval(step, delaySec*1000);
}}
function stopAutoclicker(){{
  if(acTimer){{clearInterval(acTimer);acTimer=null;document.getElementById('ac_status').innerText='Autoclicker stopped.';}}
}}
function render(){{
  const items=getFiltered();
  const box=document.getElementById('list');box.innerHTML='';
  const pct=USERS.length?Math.round((clicked.size/USERS.length)*100):0;
  document.getElementById('prog_fill').style.width=pct+'%';
  document.getElementById('prog_txt').innerText=`${{clicked.size}} / ${{USERS.length}} clicked (${{pct}}%) • Showing ${{items.length}}`;
  items.forEach((u,i)=>{{
    const label=u.username?`@${{u.username}}`:u.name;
    const isClk=clicked.has(u.id);
    const a=document.createElement('a');
    a.className='btn'+(u.is_premium?' premium-card':'')+(isClk?' clicked':'');
    a.href='javascript:void(0)';
    a.innerHTML=`<span>${{i+1}}.</span><span class="btn-text">${{esc(label)}}${{u.is_premium?' 👑':''}}<span class="badge">${{u.msg_count||1}} msg</span></span><span class="meta">${{esc(u.last_seen||u.time_ago||'')}}</span>`;
    a.onclick=()=>{{
      if(clicked.has(u.id)){{
        clicked.delete(u.id);
        localStorage.setItem('dl_clk',JSON.stringify(Array.from(clicked)));
        render();
        return;
      }}
      openMember(u, i);
    }};
    const star=document.createElement('button');
    star.textContent=shortlist.has(u.id)?'★':'☆';star.className='star'+(shortlist.has(u.id)?' active':'');
    star.onclick=(e)=>{{e.stopPropagation();if(shortlist.has(u.id))shortlist.delete(u.id);else shortlist.add(u.id);localStorage.setItem('dl_short',JSON.stringify(Array.from(shortlist)));render();}};
    a.appendChild(star);box.appendChild(a);
  }});
}}
function copyAllUsernames(){{const txt=getFiltered().filter(u=>u.username).map(u=>'@'+u.username).join('\\n');navigator.clipboard?.writeText(txt);alert('Copied usernames!');}}
function resetAllClicks(){{if(!confirm('Restore color for all faded members?'))return;clicked.clear();localStorage.setItem('dl_clk','[]');render();}}
function jump(){{const n=Number(document.getElementById('jump_no').value);const b=document.querySelectorAll('#list .btn')[n-1];if(b)b.scrollIntoView({{behavior:'smooth',block:'center'}});}}
renderMsgs();render();
</script>
</body>
</html>"""


# --- CORE ROUTES ---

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
    return {
        "password_enabled": enabled,
        "authenticated": (not enabled) or is_token_valid(token),
        "api_configured": bool(api_cfg.get("api_id") and api_cfg.get("api_hash")),
        "api_id": api_cfg.get("api_id") or "",
        "postgres_connected": bool(DATABASE_URL and HAS_PSYCOPG2),
    }


@app.post("/api/auth/unlock")
async def auth_unlock(req: AuthUnlockRequest):
    cfg = get_auth_config()
    if not cfg.get("enabled"):
        token = secrets.token_hex(24)
        ACTIVE_TOKENS[token] = time.time() + 86400 * 30
        return {"token": token, "password_enabled": False}
    if not verify_password(req.password, cfg.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Wrong password")
    token = secrets.token_hex(24)
    ACTIVE_TOKENS[token] = time.time() + 86400 * 30
    return {"token": token, "password_enabled": True}


@app.post("/api/auth/update", dependencies=[Depends(require_auth)])
async def auth_update(req: AuthUpdateRequest):
    cfg = get_auth_config()
    if cfg.get("enabled") and not verify_password(req.current_password, cfg.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    if req.enabled:
        if len(req.new_password) < 4:
            raise HTTPException(status_code=400, detail="New password must be at least 4 characters")
        cfg = {"enabled": True, "password_hash": hash_password(req.new_password)}
    else:
        cfg = {"enabled": False, "password_hash": ""}
    kv_set("auth_config", cfg)
    ACTIVE_TOKENS.clear()
    new_token = secrets.token_hex(24)
    ACTIVE_TOKENS[new_token] = time.time() + 86400 * 30
    return {"password_enabled": cfg["enabled"], "token": new_token}


@app.post("/api/config/api", dependencies=[Depends(require_auth)])
async def save_api_settings(req: ApiConfigRequest):
    if req.api_id <= 0 or not req.api_hash.strip():
        raise HTTPException(status_code=400, detail="Valid API ID and API Hash are required")
    cfg = {"api_id": int(req.api_id), "api_hash": req.api_hash.strip()}
    kv_set("api_config", cfg)
    return {"saved": True, "api_id": cfg["api_id"]}


@app.get("/api/accounts", dependencies=[Depends(require_auth)])
async def list_accounts():
    accs = get_accounts()
    return {
        "accounts": [
            {"id": a["id"], "label": a.get("real_name") or a.get("label") or a.get("phone") or a["id"], "username": a.get("username", ""), "phone": a.get("phone", "")}
            for a in accs
        ]
    }


@app.post("/api/accounts/add-session", dependencies=[Depends(require_auth)])
async def add_account_session(req: StringAccountRequest):
    api_cfg = get_api_config()
    api_id = int(api_cfg.get("api_id") or 0)
    api_hash = api_cfg.get("api_hash") or ""
    if not api_id or not api_hash:
        raise HTTPException(status_code=400, detail="Set global API ID & API Hash first.")
    client = TelegramClient(StringSession(req.session.strip()), api_id, api_hash)
    await client.connect()
    try:
        me = await client.get_me()
        real_name = f"{me.first_name or ''} {me.last_name or ''}".strip() or req.label.strip() or f"ID {me.id}"
        accs = kv_get("accounts", [])
        acc_id = f"acc_{me.id}"
        accs = [a for a in accs if a["id"] != acc_id]
        accs.append({"id": acc_id, "label": real_name, "real_name": real_name, "username": me.username or "", "phone": me.phone or "", "api_id": api_id, "api_hash": api_hash, "session": req.session.strip()})
        kv_set("accounts", accs)
        return {"id": acc_id, "label": real_name}
    finally:
        await client.disconnect()


@app.post("/api/accounts/send-code", dependencies=[Depends(require_auth)])
async def send_code(req: SendCodeRequest):
    api_cfg = get_api_config()
    api_id = int(api_cfg.get("api_id") or 0)
    api_hash = api_cfg.get("api_hash") or ""
    if not api_id or not api_hash:
        raise HTTPException(status_code=400, detail="Configure API ID & API Hash first.")
    client = TelegramClient(StringSession(), api_id, api_hash)
    await client.connect()
    try:
        sent = await client.send_code_request(req.phone.strip())
        login_id = secrets.token_hex(8)
        PENDING_LOGINS[login_id] = {"client": client, "api_id": api_id, "api_hash": api_hash, "phone": req.phone.strip(), "phone_code_hash": sent.phone_code_hash, "created": time.time()}
        return {"login_id": login_id}
    except Exception as e:
        await client.disconnect()
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/accounts/sign-in", dependencies=[Depends(require_auth)])
async def sign_in_account(req: SignInRequest):
    pending = PENDING_LOGINS.get(req.login_id)
    if not pending:
        raise HTTPException(status_code=404, detail="Login session expired")
    client: TelegramClient = pending["client"]
    try:
        try:
            await client.sign_in(phone=pending["phone"], code=req.code.strip(), phone_code_hash=pending["phone_code_hash"])
        except SessionPasswordNeededError:
            if not req.password:
                raise HTTPException(status_code=400, detail="2FA password required")
            await client.sign_in(password=req.password)
        me = await client.get_me()
        real_name = f"{me.first_name or ''} {me.last_name or ''}".strip() or pending["phone"]
        session_str = client.session.save()
        accs = kv_get("accounts", [])
        acc_id = f"acc_{me.id}"
        accs = [a for a in accs if a["id"] != acc_id]
        accs.append({"id": acc_id, "label": real_name, "real_name": real_name, "username": me.username or "", "phone": me.phone or pending["phone"], "api_id": pending["api_id"], "api_hash": pending["api_hash"], "session": session_str})
        kv_set("accounts", accs)
        PENDING_LOGINS.pop(req.login_id, None)
        await client.disconnect()
        return {"id": acc_id, "label": real_name}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.delete("/api/accounts/{account_id}", dependencies=[Depends(require_auth)])
async def logout_account(account_id: str):
    accs = kv_get("accounts", [])
    filtered = [a for a in accs if a["id"] != account_id]
    if len(filtered) == len(accs):
        raise HTTPException(status_code=404, detail="Account not found")
    kv_set("accounts", filtered)
    return {"deleted": account_id}


# --- DIRECT DM SEND ---

@app.post("/api/dm/send", dependencies=[Depends(require_auth)])
async def send_direct_dm(req: DirectSendRequest):
    acc = get_account_or_404(req.account_id)
    raw = req.target.strip()
    dest = int(raw) if raw.lstrip("-").isdigit() else (raw if raw.startswith("@") else f"@{raw}")
    msg = resolve_spintax(req.message.strip())
    if not msg:
        raise HTTPException(status_code=400, detail="Message cannot be empty.")
    try:
        async with make_client(acc) as client:
            await client.send_message(dest, msg)
        return {"sent": True, "target": str(dest)}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


# --- AUTO-SENDER ENDPOINTS ---

@app.get("/api/autosend/status", dependencies=[Depends(require_auth)])
async def autosend_status():
    return AUTO_SEND_STATE


@app.post("/api/autosend/start", dependencies=[Depends(require_auth)])
async def autosend_start(req: AutoSendStartRequest):
    global AUTO_SEND_TASK
    if AUTO_SEND_STATE["running"]:
        raise HTTPException(status_code=400, detail="Auto-send is already running.")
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


# --- AI AUTO-RESPONDER ENDPOINTS ---

@app.get("/api/ai/config", dependencies=[Depends(require_auth)])
async def get_ai_cfg():
    return get_ai_config()


@app.post("/api/ai/config", dependencies=[Depends(require_auth)])
async def update_ai_cfg(req: AiConfigUpdateRequest):
    data = req.model_dump()
    kv_set("ai_config", data)
    return {"saved": True, "config": data}


@app.get("/api/ai/status", dependencies=[Depends(require_auth)])
async def ai_status():
    return AI_REPLY_STATE


@app.post("/api/ai/start", dependencies=[Depends(require_auth)])
async def ai_start(req: AiStartRequest):
    global AI_REPLY_TASK
    if AI_REPLY_STATE["running"]:
        raise HTTPException(status_code=400, detail="AI Auto-Reply is already running.")
    dur = req.duration_minutes or int(get_ai_config().get("duration_minutes", 30))
    AI_REPLY_TASK = asyncio.create_task(run_ai_reply_worker(req.account_id, dur))
    return {"started": True, "duration_minutes": dur}


@app.post("/api/ai/stop", dependencies=[Depends(require_auth)])
async def ai_stop():
    AI_REPLY_STATE["stop_requested"] = True
    return {"stopping": True}


# --- GROUPS, SCRAPE & ARCHIVES ---

@app.get("/api/groups/{account_id}", dependencies=[Depends(require_auth)])
async def list_groups(account_id: str):
    acc = get_account_or_404(account_id)
    async with make_client(acc) as client:
        result = await client(GetDialogsRequest(offset_date=None, offset_id=0, offset_peer=InputPeerEmpty(), limit=200, hash=0))
        groups = [{"id": c.id, "access_hash": getattr(c, "access_hash", None), "title": c.title} for c in result.chats if getattr(c, "megagroup", False)]
        return {"groups": groups}


@app.post("/api/scrape", dependencies=[Depends(require_auth)])
async def scrape_groups(payload: ScrapeRequest):
    acc = get_account_or_404(payload.account_id)
    all_members: dict[int, dict] = {}
    errors: list[str] = []
    cache = kv_get("group_members_cache", {})

    async with make_client(acc) as client:
        me = await client.get_me()
        dialogs = await client(GetDialogsRequest(offset_date=None, offset_id=0, offset_peer=InputPeerEmpty(), limit=200, hash=0))
        chat_map = {c.id: c for c in dialogs.chats if getattr(c, "megagroup", False)}

        for g in payload.groups:
            members, err = await fetch_group_members_set(client, me.id, chat_map, g.id, g.access_hash, days=payload.days)
            if err:
                errors.append(err)
            for uid, info in members.items():
                if uid not in all_members:
                    all_members[uid] = info
                else:
                    all_members[uid]["msg_count"] += info["msg_count"]
                    for gt in info.get("groups", []):
                        if gt not in all_members[uid]["groups"]:
                            all_members[uid]["groups"].append(gt)
                    if info["raw_date"] > all_members[uid]["raw_date"]:
                        all_members[uid]["raw_date"] = info["raw_date"]
                        all_members[uid]["last_msg_ts"] = info["last_msg_ts"]
                        all_members[uid]["time_ago"] = info["time_ago"]

        excluded_ids: set[int] = set()
        if payload.exclude_group_id is not None:
            ex_key = str(payload.exclude_group_id)
            if ex_key in cache:
                excluded_ids = {int(x) for x in cache[ex_key].get("user_ids", [])}
            elif payload.scrape_exclude_if_missing:
                ex_members, ex_err = await fetch_group_members_set(client, me.id, chat_map, payload.exclude_group_id, payload.exclude_group_hash, days=None)
                if ex_err:
                    errors.append(f"exclude {ex_err}")
                excluded_ids = set(ex_members.keys())
                cache[ex_key] = {"title": payload.exclude_group_title or ex_key, "user_ids": list(excluded_ids), "updated_at": datetime.now(timezone.utc).isoformat()}
                kv_set("group_members_cache", cache)

    if payload.dedupe_with_saved:
        for s in kv_get("saved_scrapes", []):
            for u in s.get("users", []):
                excluded_ids.add(int(u["id"]))

    if excluded_ids:
        all_members = {uid: u for uid, u in all_members.items() if uid not in excluded_ids}

    sorted_users = sorted(all_members.values(), key=lambda x: (x.get("msg_count", 1), x.get("last_seen_ts", 0)), reverse=True)
    for u in sorted_users:
        u.pop("raw_date", None)

    saves = kv_get("saved_scrapes", [])
    save_id = f"save_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    title = payload.save_name.strip() or f"{acc.get('real_name','Acc')} - {payload.days}d ({len(sorted_users)})"
    record = {"id": save_id, "title": title, "account_id": payload.account_id, "days": payload.days, "created_at": datetime.now(timezone.utc).isoformat(), "excluded_count": len(excluded_ids), "shortlist_ids": [], "clicked_ids": [], "notes": {}, "users": sorted_users}
    saves.insert(0, record)
    kv_set("saved_scrapes", saves)
    return {"save_id": save_id, "title": title, "errors": errors, "excluded_count": len(excluded_ids), "sections": split_sections(sorted_users, []), "shortlist_ids": [], "clicked_ids": [], "notes": {}}


@app.get("/api/saves", dependencies=[Depends(require_auth)])
async def list_saves():
    saves = kv_get("saved_scrapes", [])
    return {"saves": [{"id": s["id"], "title": s["title"], "created_at": s["created_at"], "days": s.get("days", 0), "total": len(s.get("users", [])), "shortlist_count": len(s.get("shortlist_ids", [])), "clicked_count": len(s.get("clicked_ids", []))} for s in saves]}


@app.get("/api/saves/{save_id}", dependencies=[Depends(require_auth)])
async def get_save(save_id: str):
    for s in kv_get("saved_scrapes", []):
        if s["id"] == save_id:
            users, short_ids = s.get("users", []), s.get("shortlist_ids", [])
            return {"id": s["id"], "title": s["title"], "created_at": s["created_at"], "shortlist_ids": short_ids, "clicked_ids": s.get("clicked_ids", []), "notes": s.get("notes", {}), "sections": split_sections(users, short_ids)}
    raise HTTPException(status_code=404, detail="Saved scrape not found")


@app.patch("/api/saves/{save_id}/rename", dependencies=[Depends(require_auth)])
async def rename_save(save_id: str, req: RenameSaveRequest):
    saves = kv_get("saved_scrapes", [])
    for s in saves:
        if s["id"] == save_id:
            s["title"] = req.title.strip() or s["title"]
            kv_set("saved_scrapes", saves)
            return {"id": save_id, "title": s["title"]}
    raise HTTPException(status_code=404, detail="Saved scrape not found")


@app.delete("/api/saves/{save_id}", dependencies=[Depends(require_auth)])
async def delete_save(save_id: str):
    saves = kv_get("saved_scrapes", [])
    filtered = [s for s in saves if s["id"] != save_id]
    if len(filtered) == len(saves):
        raise HTTPException(status_code=404, detail="Saved scrape not found")
    kv_set("saved_scrapes", filtered)
    return {"deleted": save_id}


@app.post("/api/saves/{save_id}/sync-state", dependencies=[Depends(require_auth)])
async def sync_save_state(save_id: str, req: SyncStateRequest):
    saves = kv_get("saved_scrapes", [])
    for s in saves:
        if s["id"] == save_id:
            if req.clicked_ids is not None:
                s["clicked_ids"] = list(dict.fromkeys(int(x) for x in req.clicked_ids))
            if req.shortlist_ids is not None:
                s["shortlist_ids"] = list(dict.fromkeys(int(x) for x in req.shortlist_ids))
            kv_set("saved_scrapes", saves)
            return {"ok": True}
    raise HTTPException(status_code=404, detail="Saved scrape not found")


@app.post("/api/saves/{save_id}/note", dependencies=[Depends(require_auth)])
async def save_user_note(save_id: str, req: NoteRequest):
    saves = kv_get("saved_scrapes", [])
    for s in saves:
        if s["id"] == save_id:
            notes = s.setdefault("notes", {})
            if req.note.strip():
                notes[str(req.uid)] = req.note.strip()
            else:
                notes.pop(str(req.uid), None)
            kv_set("saved_scrapes", saves)
            return {"notes": notes}
    raise HTTPException(status_code=404, detail="Saved scrape not found")


@app.post("/api/saves/merge", dependencies=[Depends(require_auth)])
async def merge_saves(req: MergeSavesRequest):
    saves = kv_get("saved_scrapes", [])
    merged: dict[int, dict] = {}
    for s in saves:
        if s["id"] in req.save_ids:
            for u in s.get("users", []):
                uid = int(u["id"])
                if uid not in merged:
                    merged[uid] = dict(u)
                else:
                    merged[uid]["msg_count"] = merged[uid].get("msg_count", 1) + u.get("msg_count", 1)
    users = sorted(merged.values(), key=lambda x: (x.get("msg_count", 1), x.get("last_seen_ts", 0)), reverse=True)
    new_id = f"merge_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    rec = {"id": new_id, "title": req.title.strip() or f"Merged ({len(users)})", "account_id": "merged", "days": 0, "created_at": datetime.now(timezone.utc).isoformat(), "excluded_count": 0, "shortlist_ids": [], "clicked_ids": [], "notes": {}, "users": users}
    saves.insert(0, rec)
    kv_set("saved_scrapes", saves)
    return {"id": new_id, "title": rec["title"], "total": len(users)}


@app.post("/api/saves/shortlist-copy", dependencies=[Depends(require_auth)])
async def create_shortlist_save(req: ShortlistSaveRequest):
    saves = kv_get("saved_scrapes", [])
    source = next((s for s in saves if s["id"] == req.source_save_id), None)
    if not source:
        raise HTTPException(status_code=404, detail="Source scrape not found")
    wanted = set(int(x) for x in req.user_ids)
    filtered_users = [u for u in source.get("users", []) if int(u["id"]) in wanted]
    new_id = f"short_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    new_rec = {"id": new_id, "title": req.title.strip() or f"Shortlist - {source['title']} ({len(filtered_users)})", "account_id": source.get("account_id", ""), "days": source.get("days", 0), "created_at": datetime.now(timezone.utc).isoformat(), "excluded_count": 0, "shortlist_ids": [int(u["id"]) for u in filtered_users], "clicked_ids": [], "notes": source.get("notes", {}), "users": filtered_users}
    saves.insert(0, new_rec)
    kv_set("saved_scrapes", saves)
    return {"id": new_id, "title": new_rec["title"], "total": len(filtered_users)}


@app.post("/api/saves/{save_id}/remove-filtered", dependencies=[Depends(require_auth)])
async def remove_filtered_users(save_id: str, req: FilterRemoveRequest):
    saves = kv_get("saved_scrapes", [])
    for s in saves:
        if s["id"] == save_id:
            remove_set = set(int(x) for x in req.remove_ids)
            users = [u for u in s.get("users", []) if int(u["id"]) not in remove_set]
            s["users"] = users
            s["shortlist_ids"] = [x for x in s.get("shortlist_ids", []) if int(x) not in remove_set]
            s["clicked_ids"] = [x for x in s.get("clicked_ids", []) if int(x) not in remove_set]
            kv_set("saved_scrapes", saves)
            return {"id": save_id, "remaining": len(users), "sections": split_sections(users, s["shortlist_ids"])}
    raise HTTPException(status_code=404, detail="Saved scrape not found")


@app.get("/api/saves/{save_id}/download-html", dependencies=[Depends(require_auth)])
async def download_save_html(save_id: str, section: str = "all"):
    rec = next((s for s in kv_get("saved_scrapes", []) if s["id"] == save_id), None)
    if not rec:
        raise HTTPException(status_code=404, detail="Saved scrape not found")
    short_ids, clicked_ids = rec.get("shortlist_ids", []), rec.get("clicked_ids", [])
    chosen = split_sections(rec.get("users", []), short_ids).get(section, rec.get("users", []))
    html_doc = render_standalone_html(f"{rec['title']} [{section}]", chosen, short_ids, clicked_ids)
    safe_name = re.sub(r"[^a-zA-Z0-9_-]+", "_", f"{rec['title']}_{section}")[:60] + ".html"
    return Response(content=html_doc, media_type="text/html; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{safe_name}"'})


@app.get("/api/saves/{save_id}/download-csv", dependencies=[Depends(require_auth)])
async def download_save_csv(save_id: str, section: str = "all"):
    rec = next((s for s in kv_get("saved_scrapes", []) if s["id"] == save_id), None)
    if not rec:
        raise HTTPException(status_code=404, detail="Saved scrape not found")
    chosen = split_sections(rec.get("users", []), rec.get("shortlist_ids", [])).get(section, rec.get("users", []))
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "name", "username", "is_premium", "msg_count", "last_seen", "time_ago", "groups"])
    for u in chosen:
        w.writerow([u.get("id"), u.get("name"), u.get("username") or "", u.get("is_premium", False), u.get("msg_count", 1), u.get("last_seen", ""), u.get("time_ago", ""), " | ".join(u.get("groups", []))])
    safe_name = re.sub(r"[^a-zA-Z0-9_-]+", "_", f"{rec['title']}_{section}")[:60] + ".csv"
    return Response(content=buf.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{safe_name}"'})


@app.get("/api/saves/{save_id}/download-txt", dependencies=[Depends(require_auth)])
async def download_save_txt(save_id: str, section: str = "usernames"):
    rec = next((s for s in kv_get("saved_scrapes", []) if s["id"] == save_id), None)
    if not rec:
        raise HTTPException(status_code=404, detail="Saved scrape not found")
    chosen = split_sections(rec.get("users", []), rec.get("shortlist_ids", [])).get(section, rec.get("users", []))
    lines = [f"@{u['username']}" if u.get("username") else str(u["id"]) for u in chosen]
    safe_name = re.sub(r"[^a-zA-Z0-9_-]+", "_", f"{rec['title']}_{section}")[:60] + ".txt"
    return Response(content="\n".join(lines), media_type="text/plain; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{safe_name}"'})


@app.get("/api/backup/export", dependencies=[Depends(require_auth)])
async def export_backup():
    bundle = {
        "api_config": get_api_config(),
        "ai_config": get_ai_config(),
        "accounts": kv_get("accounts", []),
        "saved_scrapes": kv_get("saved_scrapes", []),
        "group_members_cache": kv_get("group_members_cache", {}),
        "sent_history": kv_get("sent_history", []),
        "exported_at": datetime.now(timezone.utc).isoformat(),
    }
    return Response(content=json.dumps(bundle, ensure_ascii=False, indent=2), media_type="application/json", headers={"Content-Disposition": 'attachment; filename="tg_scraper_backup_v4.json"'})
