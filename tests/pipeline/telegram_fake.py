"""A stand-in for the Telegram Bot API (ADR 0028), shaped after its public documentation [doc].

No real response is recorded yet (no bot token); when one is, check these shapes against it.
`FakeTelegram.client` is an httpx.Client whose requests never leave the process.
"""

from __future__ import annotations

import itertools
import json
from typing import Any

import httpx

TOKEN = "123456789:AAH" + "x" * 32
#: update ids keep growing across tests, like Telegram's, so the module-level getUpdates offset
#: left by one test never hides another test's updates
_UPDATE_IDS = itertools.count(10_000)


def key_for(env: str) -> str:
    return {"TELEGRAM_BOT_TOKEN": TOKEN}.get(env, "")


class FakeTelegram:
    def __init__(self) -> None:
        self.updates: list[dict[str, Any]] = []
        self.sent: list[dict[str, Any]] = []
        self.calls: list[tuple[str, dict[str, Any], str]] = []      # (method, payload, url)
        #: queued answers for the next sendMessage calls: (http status, body)
        self.replies: list[tuple[int, dict[str, Any]]] = []
        self.client = httpx.Client(transport=httpx.MockTransport(self._handle))

    # -------------------------------------------------- what happens in Telegram
    def bot_added(self, chat_id: int, title: str, *, chat_type: str = "supergroup", status: str = "member") -> None:
        self.updates.append({"update_id": next(_UPDATE_IDS), "my_chat_member": {
            "chat": {"id": chat_id, "title": title, "type": chat_type}, "from": {"id": 42, "is_bot": False},
            "date": 1_790_000_000, "old_chat_member": {"status": "left", "user": {"id": 1, "is_bot": True}},
            "new_chat_member": {"status": status, "user": {"id": 1, "is_bot": True}}}})

    def bot_removed(self, chat_id: int, title: str, *, chat_type: str = "supergroup") -> None:
        self.bot_added(chat_id, title, chat_type=chat_type, status="kicked")

    def message(self, chat_id: int, title: str, *, chat_type: str = "supergroup", **extra: Any) -> None:
        self.updates.append({"update_id": next(_UPDATE_IDS), "message": {
            "message_id": 7, "chat": {"id": chat_id, "title": title, "type": chat_type}, "text": "/start", **extra}})

    def answer_next_send(self, status: int, body: dict[str, Any]) -> None:
        self.replies.append((status, body))

    # -------------------------------------------------- the API
    def _handle(self, request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        payload = json.loads(request.content or b"{}")
        self.calls.append((method, payload, str(request.url)))
        if not request.url.path.startswith(f"/bot{TOKEN}/"):
            return httpx.Response(401, json={"ok": False, "error_code": 401, "description": "Unauthorized"})
        if method == "getUpdates":
            offset = payload.get("offset")
            if offset is not None:
                self.updates = [u for u in self.updates if u["update_id"] >= offset]
            return httpx.Response(200, json={"ok": True, "result": list(self.updates)})
        if method == "getMe":
            return httpx.Response(200, json={"ok": True, "result": {"id": 1, "is_bot": True,
                                                                    "username": "banteay_test_bot"}})
        if method == "sendMessage":
            if self.replies:
                status, body = self.replies.pop(0)
                return httpx.Response(status, json=body)
            self.sent.append(payload)
            return httpx.Response(200, json={"ok": True, "result": {"message_id": len(self.sent),
                                                                    "chat": {"id": payload["chat_id"]}}})
        return httpx.Response(404, json={"ok": False, "error_code": 404, "description": "Not Found"})
