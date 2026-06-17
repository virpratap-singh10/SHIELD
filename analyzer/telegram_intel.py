"""
telegram_intel.py
─────────────────
Queries Telegram's Bot API using a discovered bot token to extract
C2 intelligence: bot identity, active chats, group names, user IDs.
This is READ-ONLY — no messages are sent or modified.
"""

import requests
from typing import Dict, Any

TELEGRAM_API = "https://api.telegram.org/bot{token}/{method}"
TIMEOUT = 10


def _call(token: str, method: str, params: dict = None) -> Dict[str, Any]:
    url = TELEGRAM_API.format(token=token, method=method)
    try:
        r = requests.get(url, params=params or {}, timeout=TIMEOUT)
        return r.json()
    except Exception as e:
        return {"ok": False, "error": str(e)}


def query_bot(token: str) -> Dict[str, Any]:
    """
    Given a Telegram bot token, return all available intelligence:
      - Bot identity (getMe)
      - Recent updates / chat IDs (getUpdates)
      - Unique senders and groups
    """
    result: Dict[str, Any] = {
        "token": token,
        "bot_info": None,
        "chats": [],
        "senders": [],
        "groups": [],
        "raw_updates": [],
        "error": None,
    }

    # ── 1. Bot Identity ───────────────────────────────────────────────────────
    me = _call(token, "getMe")
    if not me.get("ok"):
        result["error"] = me.get("description", "Token invalid or bot deleted")
        return result

    result["bot_info"] = me.get("result", {})

    # ── 2. Fetch recent updates (up to 100) ───────────────────────────────────
    updates_resp = _call(token, "getUpdates", {"limit": 100, "offset": -100})
    updates = updates_resp.get("result", []) if updates_resp.get("ok") else []
    result["raw_updates"] = updates

    seen_chats: set = set()
    seen_senders: set = set()

    for update in updates:
        # Drill into message / channel_post / edited_message etc.
        msg = (
            update.get("message")
            or update.get("channel_post")
            or update.get("edited_message")
            or {}
        )
        chat = msg.get("chat", {})
        frm  = msg.get("from", {})

        # Chats / Groups
        chat_id   = chat.get("id")
        chat_type = chat.get("type", "unknown")
        chat_title = chat.get("title") or chat.get("username") or str(chat_id)

        if chat_id and chat_id not in seen_chats:
            seen_chats.add(chat_id)
            entry = {
                "chat_id":   chat_id,
                "type":      chat_type,
                "title":     chat_title,
                "username":  chat.get("username"),
            }
            result["chats"].append(entry)
            if chat_type in ("group", "supergroup", "channel"):
                result["groups"].append(entry)

        # Individual senders
        sender_id = frm.get("id")
        if sender_id and sender_id not in seen_senders:
            seen_senders.add(sender_id)
            result["senders"].append({
                "user_id":    sender_id,
                "first_name": frm.get("first_name"),
                "last_name":  frm.get("last_name"),
                "username":   frm.get("username"),
                "is_bot":     frm.get("is_bot", False),
            })

    return result
