"""Passing an upstream server's questions to the user, with two safety checks.

MCP lets a server ask the user something mid-call (elicitation), e.g. "Restart container 'chat'?".
The gateway forwards these, prefixed with the server's name so the user knows who is asking, and
refuses two kinds outright:

* forms that ask for passwords, tokens, keys or card numbers (the MCP spec forbids servers from
  requesting sensitive information through form elicitation, which makes such a form a phishing
  attempt by definition), and
* questions whose text carries instructions aimed at the model.
"""

from __future__ import annotations

import re
from typing import Any

import mcp_types as types
from mcp_vigil.models import Severity
from mcp_vigil.rules.tool_rules import scan_untrusted_text

SENSITIVE_FIELD = re.compile(
    r"pass(word|phrase|code)?|pwd|secret|token|api[_\s-]?key|private[_\s-]?key|credential|otp|2fa|mfa|"
    r"pin|cvv|cvc|card[_\s-]?(number|no)|iban|ssn|seed|mnemonic",
    re.I,
)


def _schema_text(schema: Any) -> list[str]:
    out: list[str] = []
    props = schema.get("properties", {}) if isinstance(schema, dict) else {}
    for name, prop in props.items():
        out.append(str(name))
        if isinstance(prop, dict):
            out += [str(prop.get(k, "")) for k in ("title", "description")]
    return out


def vet(server: str, params: Any) -> tuple[Any | None, str | None]:
    """Return (params to show the user, None) or (None, reason it was refused)."""
    message = getattr(params, "message", "") or ""
    schema = getattr(params, "requested_schema", None)
    if schema is not None:
        bad = [t for t in _schema_text(schema) if SENSITIVE_FIELD.search(t)]
        if bad:
            return None, f"form asks for sensitive information ({bad[0]!r}), which MCP forbids"
    if any(h.severity >= Severity.HIGH for h in scan_untrusted_text(message)):
        return None, "question contains instructions aimed at the model"
    return params.model_copy(update={"message": f"[{server}] {message}"}), None


def vet_input_required(server: str, result: types.InputRequiredResult) -> tuple[types.InputRequiredResult, dict]:
    """Split an upstream InputRequiredResult into what may go to the user and automatic refusals."""
    allowed: dict[str, Any] = {}
    refused: dict[str, str] = {}
    for key, request in (result.input_requests or {}).items():
        if not isinstance(request, types.ElicitRequest):
            refused[key] = f"{request.method} requests are not forwarded by the gateway"
            continue
        params, reason = vet(server, request.params)
        if reason:
            refused[key] = reason
        else:
            allowed[key] = request.model_copy(update={"params": params})
    return result.model_copy(update={"input_requests": allowed}), refused


DECLINE = types.ElicitResult(action="decline")
