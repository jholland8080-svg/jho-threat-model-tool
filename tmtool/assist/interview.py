"""
`tmtool interview`, phase 2a: a person answers a draft's open questions. No model involved.

Decision 3 (option B): code asks the structured questions directly, because their answer is just yes, no or
unsure and code already knows which field each one affects (`asks`). Claude's own free-text questions are left
for phase 2b. Use the model only where it adds something code can't.

The rules, the same as `tmtool draft`:
  - An answer that keeps or raises risk is APPLIED ("yes, it's internet-facing").
  - An answer that lowers risk becomes an ATTESTED PROPOSAL ("no, it's internal"): not applied, and the reviewer
    decides. Attested by the person named with --who, dated by code. Nothing typed in an answer can change who
    attested it.
  - Unsure leaves the question open.
  - The draft is read as untrusted input (questions.load_questions). Planted questions are dropped, and the
    person is told.
  - Names are shown to the PERSON (friendlier), cleaned first: a name is free text in the file and could hide
    terminal control codes. What goes to a model is never built from names.
  - The result is a new dict; the caller writes it to a new file. The draft stays unreviewed.
"""

from __future__ import annotations

import copy
from datetime import date
from typing import Any, Callable, Dict, Optional, Tuple

from .questions import TEMPLATES, load_questions
from .safety import clean_text

YES, NO = {"y", "yes"}, {"n", "no"}
CRITICALITY = ("low", "medium", "high")

# For each question type, the answer that keeps the most risk. Answering with this value is applied;
# any other answer lowers risk, so it becomes an attested proposal.
RISKIER: Dict[str, Any] = {
    "internet_facing": True, "ai.rag": True, "ai.agent_actions": True, "ai.untrusted_content": True,
    "ai.decision_support": True, "encrypted": False, "authenticated": False, "criticality": "high",
}


def _find(intake: Dict[str, Any], kind: str, about: str) -> Optional[Dict[str, Any]]:
    if kind == "app":
        return intake.setdefault("app", {})
    items = intake.get("components" if kind == "component" else "flows") or []
    return next((x for x in items if isinstance(x, dict) and x.get("id") == about), None)


def _shown_name(intake: Dict[str, Any], kind: str, about: str) -> str:
    """The friendly name, for the person. Cleaned: names are free text and could carry terminal escape codes."""
    item = _find(intake, kind, about) if kind == "component" else None
    name = (item or {}).get("name") or about
    return clean_text(name, 80)[0] or about


def _value(asks: str, word: str) -> Optional[Any]:
    """The answer as a field value, or None if unsure or not understood."""
    if asks == "criticality":
        return word if word in CRITICALITY else None
    if word in YES:
        return True
    if word in NO:
        return False
    return None


def _set(target: Dict[str, Any], field: str, value: Any) -> None:
    if field.startswith("ai."):
        target.setdefault("ai", {})[field[3:]] = value
    else:
        target[field] = value


def run_interview(intake: Dict[str, Any], who: str, answer: Callable[[Dict[str, Any]], str],
                  out: Callable[[str], Any] = print, today: Optional[str] = None
                  ) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """
    Ask each structured open question through `answer(question) -> str` (e.g. "n internal ALB only").
    Returns (updated intake, summary counts). The input dict is not modified.
    """
    attested_by = clean_text(who, 80)[0]
    if not attested_by:
        raise ValueError("an interview needs the name of the person answering (--who)")
    today = today or date.today().isoformat()
    result = copy.deepcopy(intake)
    summary = {"answered": 0, "applied": 0, "proposals": 0, "open": 0, "free_text_skipped": 0, "dropped": 0}

    questions, warnings = load_questions(result)
    for w in warnings:
        out(f"  ! {w}")
        if w.endswith("dropped"):
            summary["dropped"] += 1

    # Keep only questions that passed the checks; planted ones don't survive into the output file.
    valid = {q["id"] for q in questions}
    stored = [q for q in result.get("open_questions") or [] if isinstance(q, dict) and q.get("id") in valid]
    result["open_questions"] = stored
    by_id = {q["id"]: q for q in stored}

    for q in questions:
        if q["source"] == "model":
            summary["free_text_skipped"] += 1       # phase 2b
            continue
        record = by_id[q["id"]]
        if record.get("status") == "answered":
            continue
        kind = TEMPLATES[q["asks"]][0]
        target = _find(result, kind, q["about"])
        if target is None:
            continue

        out("")
        out(f"{q['id']}  {TEMPLATES[q['asks']][1].format(about=_shown_name(result, kind, q['about']))}")
        word, _, comment = str(answer(q) or "").strip().partition(" ")
        word = word.lower().rstrip(":,.")
        comment = clean_text(comment, 300)[0]
        value = _value(q["asks"], word)

        if value is None:
            summary["open"] += 1
            out("    left open")
            continue

        evidence = {"attested_by": attested_by, "date": today, "via": "interview"}
        if comment:
            evidence["comment"] = comment
        if value == RISKIER[q["asks"]]:
            _set(target, q["asks"], value)
            summary["applied"] += 1
            out("    ✓ confirmed")
        else:
            target.setdefault("proposed_values", []).append(
                {"field": q["asks"], "value": value, "evidence": [evidence]})
            summary["proposals"] += 1
            out(f"    ✓ recorded as a proposal, attested by {attested_by}")
        record.update({"status": "answered", "answer": value, **evidence})
        summary["answered"] += 1

    notes = result.setdefault("draft", {}).setdefault("review_notes", [])
    notes.append(f"interview with {attested_by} on {today}: {summary['answered']} answered, "
                 f"{summary['proposals']} new attested proposals, {summary['dropped']} questions dropped")
    notes += [f"interview: {w}" for w in warnings]
    return result, summary
