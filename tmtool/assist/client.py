"""
Model provider. One small function so the rest of the code doesn't care where Claude runs.

Providers (TMTOOL_PROVIDER):
  anthropic (default)  Claude API. Credentials, most secure first:
                         1. `ant auth login`: short-lived token per run, no API key on disk
                         2. ANTHROPIC_API_KEY in the environment
  bedrock              Claude on Amazon Bedrock in your own AWS account (for corporate use: data stays in
                       the account, IAM and CloudTrail apply). Uses the normal AWS credential chain, e.g.
                       `aws sso login`. Needs `pip install boto3`. Model IDs are Bedrock IDs.

The anthropic package is imported lazily, so the core tool and the tests never need it.
"""

from __future__ import annotations

import os
# bandit B404 reviewed: subprocess is used only to call the `ant` CLI with fixed arguments.
import subprocess  # nosec B404
from typing import Any

DEFAULT_MODEL = "claude-sonnet-5-5"
PROVIDERS = ("anthropic", "bedrock")


class AssistError(Exception):
    """Raised when the assistant can't run (missing package, credentials, bad settings)."""


def _import_anthropic() -> Any:
    try:
        import anthropic  # noqa: WPS433 (lazy on purpose)
    except ImportError:
        raise AssistError("The assist features need the Anthropic SDK: pip install -r requirements-assist.txt")
    return anthropic


def make_client(provider: str = "") -> Any:
    provider = (provider or os.environ.get("TMTOOL_PROVIDER") or "anthropic").lower()
    if provider not in PROVIDERS:
        raise AssistError(f"TMTOOL_PROVIDER must be one of {', '.join(PROVIDERS)}")
    anthropic = _import_anthropic()

    if provider == "bedrock":
        region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
        if not region:
            raise AssistError("Set AWS_REGION for the Bedrock provider.")
        return anthropic.AnthropicBedrock(aws_region=region)

    if os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"):
        return anthropic.Anthropic()
    try:
        # B603: fixed arguments, no shell, no external input.
        # B607: `ant` is found via PATH because install locations vary. Accepted risk: anything able to
        # plant a fake `ant` in your PATH already runs code as you.
        result = subprocess.run(  # nosec B603 B607
            ["ant", "auth", "print-credentials", "--access-token"],
            capture_output=True, text=True, check=True, timeout=60,
        )
        token = result.stdout.strip()
        if token:
            return anthropic.Anthropic(auth_token=token)
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        pass
    raise AssistError("No Claude credentials found. Run `ant auth login` (recommended) or set ANTHROPIC_API_KEY.")


def model_name(override: str = "") -> str:
    return override or os.environ.get("TMTOOL_MODEL") or DEFAULT_MODEL


# ---------------------------------------------------------------------------- API errors

class ApiError(AssistError):
    """An error from the Anthropic API, as one clear line plus a fixed category for the run log."""

    def __init__(self, category: str, message: str):
        super().__init__(message)
        self.category = category


_API_MESSAGES = {
    "billing": "your credit balance is too low. Add credit under Plans & Billing in the Console.",
    "auth": "your credentials were rejected. Run `ant auth login` again (or check ANTHROPIC_API_KEY).",
    "permission": "this account isn't allowed to do that. Check the model name and your workspace access.",
    "not_found": "not found. Check the model name (--model or TMTOOL_MODEL).",
    "rate_limit": "you're being rate limited. Wait a minute and try again.",
    "overloaded": "the API is temporarily unavailable. Try again shortly.",
    "connection": "can't reach the Anthropic API. Check your network connection.",
    "bad_request": "the request was rejected as invalid.",
    "api_other": "the request failed.",
}


def is_api_error(exc: BaseException) -> bool:
    """True for errors raised by the anthropic SDK. Checked by module, so this works without importing it."""
    return type(exc).__module__.split(".")[0] == "anthropic"


def api_error_category(exc: BaseException) -> str:
    status = getattr(exc, "status_code", None)
    if type(exc).__name__ in ("APIConnectionError", "APITimeoutError"):
        return "connection"
    if "credit balance" in str(exc).lower():
        return "billing"
    return {401: "auth", 403: "permission", 404: "not_found", 429: "rate_limit", 400: "bad_request"}.get(
        status, "overloaded" if isinstance(status, int) and status >= 500 else "api_other")


def friendly_api_error(exc: BaseException) -> ApiError:
    """Our own fixed wording, never the API's raw text, plus the request id for support."""
    category = api_error_category(exc)
    message = f"Anthropic API: {_API_MESSAGES[category]}"
    request_id = getattr(exc, "request_id", None)
    if request_id:
        message += f" (request {request_id})"
    return ApiError(category, message)