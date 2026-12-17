"""
Open questions as STRUCTURE, not prose (decision 2 for `tmtool interview`).

A draft stores two kinds of question:
  source: code   Written by our code. Stored as `about` (a component, flow or "app") plus `asks` (a field from
                 TEMPLATES). The `question` text in the file is for humans; when a draft is read back in, it is
                 IGNORED and the sentence is rendered again from the structure. Editing it does nothing.
  source: model  Written by Claude in its own words. The text is all there is, so it's treated as untrusted:
                 cleaned again and scanned for instructions on every load, and marked `untrusted`.

Why: a draft is a plain file that anyone with access can edit. When `interview` gives its questions to Claude,
an edited question could carry instructions. Structure can't: an edit can only change WHICH component or
field is asked about, and both are checked against fixed lists.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .safety import clean_text, find_instructions

ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,40}$")   # same rule as draft.py: ids can't carry free text
FLOW_ID_RE = re.compile(r"^F\d{1,4}$")

# asks -> (what it's about, sentence). Rendered with the component or flow ID, never its name:
# names are free text in the file, and an edited name could carry instructions.
TEMPLATES: Dict[str, Tuple[str, str]] = {
    "internet_facing": ("component", "Is '{about}' reachable from the internet? The draft assumes yes until "
                                     "confirmed."),
    "ai.rag": ("component", "For '{about}': does it retrieve company documents (ai.rag)?"),
    "ai.agent_actions": ("component", "For '{about}': can it call tools or take actions (ai.agent_actions)?"),
    "ai.untrusted_content": ("component", "For '{about}': does it read emails, web pages, uploads or other "
                                          "outside content (ai.untrusted_content)?"),
    "ai.decision_support": ("component", "For '{about}': does it inform customer or financial decisions "
                                         "(ai.decision_support)?"),
    "encrypted": ("flow", "Is flow {about} encrypted in transit?"),
    "authenticated": ("flow", "Is flow {about} authenticated?"),
    "criticality": ("app", "What is the app's business criticality (low, medium or high)? The draft assumes "
                           "high."),
}


def render(about: str, asks: str) -> str:
    return TEMPLATES[asks][1].format(about=about)


def load_questions(intake: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[str]]:
    """
    Read a draft's open questions as untrusted input. Returns (questions, warnings).
    Each question: id, source, about, text, untrusted (and asks, for code questions).
    """
    components = {c.get("id") for c in intake.get("components") or [] if isinstance(c, dict)}
    flows = {f.get("id") for f in intake.get("flows") or [] if isinstance(f, dict)}
    targets = {"component": {c for c in components if isinstance(c, str) and ID_RE.match(c)},
               "flow": {f for f in flows if isinstance(f, str) and FLOW_ID_RE.match(f)},
               "app": {"app"}}

    questions: List[Dict[str, Any]] = []
    warnings: List[str] = []
    seen = set()
    for i, q in enumerate(intake.get("open_questions") or [], start=1):
        if not isinstance(q, dict):
            warnings.append(f"open question #{i} is not a mapping; dropped")
            continue
        qid = clean_text(q.get("id") or f"Q{i}", 12)[0]
        if qid in seen:
            warnings.append(f"{qid}: duplicate question id; dropped")
            continue
        seen.add(qid)
        source, about = q.get("source"), q.get("about")

        if source == "code":
            asks = q.get("asks")
            if asks not in TEMPLATES:
                warnings.append(f"{qid}: unknown question type; dropped")
                continue
            if about not in targets[TEMPLATES[asks][0]]:
                warnings.append(f"{qid}: asks about something that isn't in the draft; dropped")
                continue
            questions.append({"id": qid, "source": "code", "about": about, "asks": asks,
                              "text": render(about, asks), "untrusted": False})

        elif source == "model":
            raw = str(q.get("question") or "")
            text, removed = clean_text(raw, 400)
            if removed or find_instructions(raw):
                warnings.append(f"{qid}: question text contained {', '.join(sorted(set(removed))) or 'instruction-like text'}; "
                                "cleaned")
            all_targets = targets["component"] | targets["flow"] | {"app"}
            questions.append({"id": qid, "source": "model", "about": about if about in all_targets else "app",
                              "text": text, "untrusted": True})

        else:
            warnings.append(f"{qid}: unknown source; dropped")
    return questions, warnings
