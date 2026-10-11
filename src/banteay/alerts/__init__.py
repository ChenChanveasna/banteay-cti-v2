"""Telegram alerts from scheduled searches (ADR 0028). Same layer as `sources`: no database, no session.

    rules.py      WHEN a run sends a message      (decide)
    messages.py   WHAT the message says           (run_alert, failure_alert, connected_alert, show)
    telegram.py   HOW it reaches Telegram         (send_message, get_updates, get_me, chat_events)

`pipeline/alerts.py` joins them to the database: it finds the team chat, filters out what may not
leave Banteay, sends after the run is committed, and records the result on the run's job.
"""

from .messages import Finding, connected_alert, failure_alert, run_alert, show
from .rules import Decision, decide
from .telegram import (
    ChatEvent,
    SendResult,
    chat_events,
    get_me,
    get_updates,
    scrub,
    send_message,
    token_problem,
)

__all__ = ["ChatEvent", "Decision", "Finding", "SendResult", "chat_events", "connected_alert", "decide",
           "failure_alert", "get_me", "get_updates", "run_alert", "scrub", "send_message", "show", "token_problem"]
