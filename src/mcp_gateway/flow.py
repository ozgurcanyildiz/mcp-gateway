"""Flow control: once untrusted content has entered the conversation, stop data from leaving.

This is the runtime answer to the "lethal trifecta" (mcp-vigil rule V401). The gateway cannot tell
whether the model has been manipulated, but it can tell *when manipulation became possible*: the
first time a tool that reads attacker-controllable content returns, or any result is flagged as
containing instructions. From that point on, tools that can send data somewhere are refused for the
rest of the session. Reading stays possible, so the agent remains useful; only the way out is shut.

The idea follows the "plan-then-execute" and dual-LLM patterns from the prompt-injection literature,
reduced to what a proxy can enforce without seeing the model.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field

from mcp_vigil.models import ToolInfo
from mcp_vigil.rules.flows import Capability, classify

UNTRUSTED, PRIVATE, SEND = Capability.UNTRUSTED_INPUT, Capability.PRIVATE_DATA, Capability.EXTERNAL_SEND
URL_ONLY = "takes a URL"


@dataclass
class FlowPolicy:
    mode: str = "block"  # "block" | "warn" | "off"
    untrusted: list[str] = field(default_factory=list)  # globs forcing a capability on
    private: list[str] = field(default_factory=list)
    send: list[str] = field(default_factory=list)
    trusted: list[str] = field(default_factory=list)  # globs forcing every capability off
    strict_urls: bool = False  # also block tools whose only way out is the URL they request


@dataclass
class ToolFlow:
    capabilities: dict[Capability, str]

    @property
    def sends(self) -> bool:
        return SEND in self.capabilities

    @property
    def sends_only_via_url(self) -> bool:
        return self.sends and self.capabilities[SEND].startswith(URL_ONLY)


def _match(name: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


class FlowTracker:
    def __init__(self, policy: FlowPolicy):
        self.policy = policy
        self.tools: dict[str, ToolFlow] = {}
        self.tainted_by: str | None = None
        self.refused = 0

    def register(self, public_name: str, info: ToolInfo) -> None:
        p = self.policy
        if _match(public_name, p.trusted):
            self.tools[public_name] = ToolFlow({})
            return
        caps = dict(classify(info).capabilities)
        for cap, globs in ((UNTRUSTED, p.untrusted), (PRIVATE, p.private), (SEND, p.send)):
            if _match(public_name, globs):
                caps[cap] = "configured in [flow]"
        self.tools[public_name] = ToolFlow(caps)

    @property
    def active(self) -> bool:
        return self.policy.mode != "off"

    def would_refuse(self, public_name: str) -> str | None:
        """Why this call must not go ahead now, or None."""
        if not self.active or self.tainted_by is None:
            return None
        flow = self.tools.get(public_name)
        if flow is None or not flow.sends:
            return None
        if flow.sends_only_via_url and not self.policy.strict_urls:
            return None
        return (
            f"this tool can send data out ({flow.capabilities[SEND]}) and the conversation already contains "
            "untrusted content "
            f"(from {self.tainted_by}). Sending data out is disabled for the rest of this session so planted "
            "instructions cannot exfiltrate anything. Ask the user to start a new session if this send is intended."
        )

    def after_call(self, public_name: str, flagged: bool) -> None:
        if not self.active or self.tainted_by is not None:
            return
        flow = self.tools.get(public_name)
        if flagged:
            self.tainted_by = f"{public_name} (result contained instructions)"
        elif flow is not None and UNTRUSTED in flow.capabilities:
            self.tainted_by = f"{public_name} ({flow.capabilities[UNTRUSTED]})"

    def summary(self) -> dict:
        def names(cap: Capability) -> list[str]:
            return sorted(n for n, f in self.tools.items() if cap in f.capabilities)

        return {
            "mode": self.policy.mode,
            "tainted_by": self.tainted_by,
            "refused_calls": self.refused,
            "untrusted_input_tools": names(UNTRUSTED),
            "private_data_tools": names(PRIVATE),
            "sending_tools": sorted(n for n, f in self.tools.items() if self._lockable(f)),
            "url_tools_left_open": sorted(n for n, f in self.tools.items() if f.sends and not self._lockable(f)),
        }

    def _lockable(self, flow: ToolFlow) -> bool:
        return flow.sends and (self.policy.strict_urls or not flow.sends_only_via_url)
