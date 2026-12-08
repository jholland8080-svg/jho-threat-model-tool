# 0002: Run log records outcomes, not content

**Date:** 2026-12-08 · **Status:** Accepted

## Context
tmtool's self-threat-model found no audit trail for `tmtool draft` (T-004, T-013, T-017). If a draft looks
wrong, there's no record of what the model did, or what the code allowed or blocked. But a log is also one
more file about someone's system, so what goes in it is a security decision.

## Options considered
1. **A: Log everything** (full tool calls, quotes, names). Best for investigating, but it's another full copy
   of sensitive architecture details to protect.
2. **B: Log outcomes only.** Which tool was called, accepted or rejected, and a rejection category. Nothing
   from the documents.
3. **C: Outcomes plus fingerprints.** B, plus hashes of each request and tool call, so a run can be checked
   against the source documents later without the log revealing them. Costs nothing in tokens or
   noticeable compute, but adds complexity: hashes must be reproducible (stable serialization, a recorded
   code version), and hashes of small values can be guessed unless they use a secret key (HMAC).

## Decision
I chose B because it is less potential security risk than A but closes the gap of not having audit logging,
and it's an easier path to upgrade, so I built it to support C later.

Each run writes `local/runs/<time>.jsonl` (owner-only, git-ignored, blocked by pre-commit and CI):
- `run_start`: model, provider, code version, number of sources, redaction counts (never values)
- `model_turn`: stop reason, input and output tokens
- `tool_call`: tool name, accepted or rejected, and a rejection category
- `run_end`: totals, and whether the run finished. Written even if the run crashes.

Two leaks this guards against, because both come from the model:
- **Error messages.** Rejections like "component 'chat-ui' already exists" contain names and quotes, so the
  log records a fixed category (`duplicate`, `quote_not_found`, `unknown_tool`...) and never the message.
- **Tool names.** A fooled model can call a "tool" named anything, so only names the code knows are logged.

Built for C: every line has `"schema": 1`, so fingerprints can be added as schema 2 without breaking older
logs. Runs logged before that upgrade will never have fingerprints.

## Consequences
- **A bad run can now be reconstructed:** how many turns, what was attempted, what the code blocked and why.
  The worst-case test run shows `quote_not_found`, `duplicate` and `unknown_tool`; a real run that looks like
  that is a signal something pushed the model.
- **Cost is visible.** Token counts per turn show that input grows every turn, because each turn resends the
  whole conversation. Prompt caching is the fix if cost matters.
- **Blind spot: downgrades look like successes.** When the code accepts a call but turns a claim into a
  proposal, the log says `accepted`. A third outcome, `downgraded`, would close this without logging content.
- **The code version is only exact for committed code.** A run with uncommitted changes logs the last commit.
- **The log can't show *what* was claimed or blocked,** only that something was. That's the price of B; C
  narrows it.
- **Tests must not write real logs.** The CLI test wrote into `local/runs/` until it was moved into a
  temporary folder.
