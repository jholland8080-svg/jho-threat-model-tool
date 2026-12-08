"""
Run log for `tmtool draft` (decision record 0002: option B, built so C can be added later).

Records WHAT HAPPENED in a run without recording anything from the documents:
  run_start   time, model, provider, code version, number of sources, redaction COUNTS (never values)
  model_turn  why the model stopped, token counts
  tool_call   tool name, accepted or rejected, and a rejection CATEGORY (never the message)
  run_end     totals, and whether the run finished

Two leaks this guards against:
  - Rejection messages contain names and quotes ("component 'chat-ui' already exists"), so only a category
    is logged.
  - The tool NAME comes from the model too. A fooled model can call a "tool" named anything, so only names
    the code knows are logged; anything else becomes "unknown".

Every line is JSON with "schema": 1. Option C (fingerprints) can add fields as schema 2.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Optional

from .. import __version__

SCHEMA = 1

# First match wins, so the more specific phrases come first.
_CATEGORIES = [
    ("quote_not_found", "quote not found"),
    ("unknown_tool", "unknown tool"),
    ("duplicate", "already exists"),
    ("duplicate", "already proposed"),
    ("missing_reference", "doesn't exist yet"),
    ("missing_evidence", "needs at least one quote"),
    ("limit_reached", "too many"),
    ("invalid_format", "must be"),
    ("invalid_format", "needs source"),
    ("unknown_value", "unknown "),
]


def categorize(message: str) -> str:
    """Turn a rejection message into a fixed category. The message itself is never logged."""
    m = str(message).lower()
    for category, phrase in _CATEGORIES:
        if phrase in m:
            return category
    return "other"


def code_version() -> str:
    """The git commit this code came from, read straight from .git (no subprocess). 'unknown' if not a repo."""
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    git = os.path.join(root, ".git")
    try:
        with open(os.path.join(git, "HEAD")) as fh:
            head = fh.read().strip()
        if not head.startswith("ref: "):
            return head[:12]
        ref = head[5:]
        ref_file = os.path.join(git, ref)
        if os.path.exists(ref_file):
            with open(ref_file) as fh:
                return fh.read().strip()[:12]
        with open(os.path.join(git, "packed-refs")) as fh:
            for line in fh:
                if line.strip().endswith(" " + ref):
                    return line.split()[0][:12]
    except OSError:
        pass
    return "unknown"


class RunLog:
    def __init__(self, path: str, known_tools: Iterable[str]):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)  # owner-only, like drafts
        self._fh = os.fdopen(fd, "a")
        self.path = path
        self.known_tools = set(known_tools)
        self.counts: Dict[str, int] = {"model_turns": 0, "tool_calls": 0, "rejected": 0}

    def _write(self, event: str, **fields: Any) -> None:
        record = {"schema": SCHEMA, "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "event": event, **fields}
        self._fh.write(json.dumps(record, sort_keys=True) + "\n")
        self._fh.flush()  # written immediately, so a crash still leaves a record

    def start(self, model: str, provider: str, sources: int, redactions: Dict[str, int]) -> None:
        self._write("run_start", model=model, provider=provider or "unknown", code_version=code_version(),
                    tmtool_version=__version__, sources=sources, redactions=dict(redactions))

    def model_turn(self, stop_reason: str, usage: Optional[Any] = None) -> None:
        self.counts["model_turns"] += 1
        self._write("model_turn", stop_reason=str(stop_reason),
                    input_tokens=getattr(usage, "input_tokens", None),
                    output_tokens=getattr(usage, "output_tokens", None))

    def tool_call(self, tool: str, accepted: bool, error_message: str = "") -> None:
        self.counts["tool_calls"] += 1
        fields: Dict[str, Any] = {"tool": tool if tool in self.known_tools else "unknown",
                                  "outcome": "accepted" if accepted else "rejected"}
        if not accepted:
            self.counts["rejected"] += 1
            fields["reason"] = categorize(error_message)
        self._write("tool_call", **fields)

    def end(self, finished: bool, error: Optional[str] = None) -> None:
        fields: Dict[str, Any] = {"finished": finished, **self.counts}
        if error:
            fields["error"] = error  # a fixed category, never the error's text
        self._write("run_end", **fields)
        self._fh.close()
