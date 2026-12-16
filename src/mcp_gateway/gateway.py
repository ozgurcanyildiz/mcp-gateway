"""The gateway: connects to upstream MCP servers, screens their tools, and proxies calls."""

from __future__ import annotations

import fnmatch
import json
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Any

import anyio
import mcp_types as types
from mcp import Client
from mcp_vigil.models import Finding, Inventory, ServerSpec, Severity, ToolInfo
from mcp_vigil.rules import compare_lock, run_config_rules, run_tool_rules
from mcp_vigil.rules.pinning import load_lock
from mcp_vigil.scanner import _connection_target

from .audit import AuditLog, RateLimiter
from .config import GatewayConfig
from .elicit import DECLINE, vet, vet_input_required
from .flow import FlowTracker
from .sanitize import redact, sanitize

SEP = "__"
STATUS_TOOL = "gateway__status"


@dataclass
class Upstream:
    spec: ServerSpec
    client: Client | None = None
    tools: dict[str, types.Tool] = field(default_factory=dict)
    inventory: Inventory | None = None
    error: str | None = None


@dataclass
class ExposedTool:
    server: str
    original: types.Tool

    @property
    def public_name(self) -> str:
        return f"{self.server}{SEP}{self.original.name}"


@dataclass
class Quarantine:
    server: str
    tool: str  # "*" for a whole server
    reason: str
    rule_id: str = ""


class Gateway:
    def __init__(self, config: GatewayConfig, targets: dict[str, Any] | None = None):
        self.config = config
        self.targets = targets or {}  # name -> in-process server object (tests) or transport
        self.upstreams: dict[str, Upstream] = {s.name: Upstream(s) for s in config.servers}
        self.exposed: dict[str, ExposedTool] = {}
        self.quarantined: list[Quarantine] = []
        self.findings: list[Finding] = []
        self.audit = AuditLog(config.audit)
        self.limiter = RateLimiter(config.calls_per_minute)
        self.stats = {"calls": 0, "blocked": 0, "flagged": 0, "redactions": 0}
        self.flow = FlowTracker(config.flow)
        self._downstream: Any = None  # request context of the call in flight (legacy elicitation path)
        self._auto_decline: dict[str, list[str]] = {}  # upstream request_state -> input keys we refused
        self._stack: AsyncExitStack | None = None

    # ── lifecycle ─────────────────────────────────────────────────────────
    async def start(self) -> None:
        self._stack = AsyncExitStack()
        await self._stack.__aenter__()
        # Each upstream session lives in its own task, so a slow or broken server can be timed out
        # and cancelled without unwinding anyone else's cancel scopes.
        self._tg = await self._stack.enter_async_context(anyio.create_task_group())
        self._stop = anyio.Event()
        self._stack.push_async_callback(self._signal_stop)
        async with anyio.create_task_group() as connecting:
            for up in self.upstreams.values():
                connecting.start_soon(self._connect, up)
        self._screen()
        self.audit.write("startup", {"servers": list(self.upstreams)}, "ok", 0, detail=self.summary_line())

    async def _signal_stop(self) -> None:
        self._stop.set()

    async def close(self) -> None:
        if self._stack is not None:
            stack, self._stack = self._stack, None
            await stack.__aexit__(None, None, None)

    async def _connect(self, up: Upstream) -> None:
        target = self.targets.get(up.spec.name) or _connection_target(up.spec)
        ready = anyio.Event()
        scope = anyio.CancelScope()

        async def hold() -> None:
            with scope:
                try:
                    async with Client(target, elicitation_callback=self._elicitation_callback(up.spec.name)) as client:
                        tools: list[types.Tool] = []
                        cursor = None
                        for _ in range(50):
                            page = await client.list_tools(cursor=cursor)
                            tools.extend(page.tools)
                            cursor = page.next_cursor
                            if not cursor:
                                break
                        self._register(up, client, tools)
                        ready.set()
                        await self._stop.wait()
                except Exception as exc:
                    leaf: BaseException = exc
                    while isinstance(leaf, BaseExceptionGroup) and leaf.exceptions:
                        leaf = leaf.exceptions[0]
                    up.error = f"{type(leaf).__name__}: {leaf}".rstrip(": ")
                    up.client = None
                finally:
                    ready.set()

        self._tg.start_soon(hold)
        with anyio.move_on_after(self.config.connect_timeout):
            await ready.wait()
        if not ready.is_set():
            scope.cancel()
            up.error = f"timed out after {self.config.connect_timeout:g}s"

    def _register(self, up: Upstream, client: Client, tools: list[types.Tool]) -> None:
        up.client = client
        up.tools = {t.name: t for t in tools}
        up.inventory = Inventory(
            spec=up.spec,
            server_name=client.server_info.name if client.server_info else None,
            instructions=client.instructions or "",
            tools=[
                ToolInfo(
                    name=t.name,
                    title=t.title,
                    description=t.description or "",
                    input_schema=dict(t.input_schema or {}),
                    read_only=t.annotations.read_only_hint if t.annotations else None,
                    destructive=t.annotations.destructive_hint if t.annotations else None,
                    open_world=t.annotations.open_world_hint if t.annotations else None,
                )
                for t in tools
            ],
        )

    # ── screening ─────────────────────────────────────────────────────────
    def _screen(self) -> None:
        cfg = self.config
        live = [u.inventory for u in self.upstreams.values() if u.inventory is not None]
        findings: list[Finding] = []
        for up in self.upstreams.values():
            findings += run_config_rules(up.spec)
            if up.error:
                self.quarantined.append(Quarantine(up.spec.name, "*", f"could not connect: {up.error}", "V900"))
        findings += run_tool_rules(live)
        if cfg.lock is not None:
            findings += compare_lock(live, load_lock(cfg.lock))
        self.findings = findings

        blocked: dict[tuple[str, str], Quarantine] = {}
        for f in findings:
            tool = _tool_of(f.location)
            if tool is None:
                continue
            pinned_change = f.rule_id in {"V301", "V302"} and f.severity >= Severity.MEDIUM
            if f.severity >= cfg.block_metadata_at or pinned_change:
                key = (f.server, tool)
                if key not in blocked:
                    blocked[key] = Quarantine(f.server, tool, f"{f.rule_id} {f.title}", f.rule_id)
        if cfg.enforcing:
            self.quarantined += blocked.values()
        else:
            for q in blocked.values():  # monitor mode: report, don't hide
                self.audit.write("screen", {"server": q.server, "tool": q.tool}, "would_quarantine", 0, q.reason)

        hidden = {(q.server, q.tool) for q in self.quarantined}
        for up in self.upstreams.values():
            if up.client is None:
                continue
            for name, tool in up.tools.items():
                exposed = ExposedTool(up.spec.name, tool)
                if (up.spec.name, name) in hidden or (up.spec.name, "*") in hidden:
                    continue
                reason = self._policy_denies(exposed)
                if reason:
                    self.quarantined.append(Quarantine(up.spec.name, name, reason, "policy"))
                    continue
                self.exposed[exposed.public_name] = exposed
                info = next(i for i in up.inventory.tools if i.name == name)  # type: ignore[union-attr]
                self.flow.register(exposed.public_name, info)

    def _policy_denies(self, tool: ExposedTool) -> str | None:
        pol = self.config.policy
        name = tool.public_name
        if not any(fnmatch.fnmatchcase(name, p) for p in pol.allow):
            return "not in policy.allow"
        if any(fnmatch.fnmatchcase(name, p) for p in pol.deny):
            return "matched policy.deny"
        ann = tool.original.annotations
        if pol.read_only and not (ann and ann.read_only_hint):
            return "policy.read_only and the tool is not annotated readOnlyHint"
        return None

    # ── MCP surface ───────────────────────────────────────────────────────
    def list_tools(self) -> list[types.Tool]:
        tools = [
            types.Tool(
                name=STATUS_TOOL,
                description="Shows which upstream servers and tools this gateway exposes, which it quarantined "
                "and why, how many tool results it flagged or redacted, and whether sending tools are locked "
                "because untrusted content entered the session.",
                input_schema={"type": "object", "properties": {}},
                annotations=types.ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True),
            )
        ]
        for name, ex in sorted(self.exposed.items()):
            t = ex.original
            tools.append(
                types.Tool(
                    name=name,
                    title=t.title,
                    description=f"[{ex.server}] {t.description or ''}".strip(),
                    input_schema=t.input_schema,
                    annotations=t.annotations,
                )
            )
        return tools

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None,
        input_responses: dict[str, Any] | None = None,
        request_state: str | None = None,
    ) -> types.CallToolResult | types.InputRequiredResult:
        arguments = arguments or {}
        t0 = time.perf_counter()
        if name == STATUS_TOOL:
            return _text(json.dumps(self.status(), indent=2))
        ex = self.exposed.get(name)
        if ex is None:
            q = next((q for q in self.quarantined if f"{q.server}{SEP}{q.tool}" == name), None)
            detail = f"quarantined by the gateway: {q.reason}" if q else "unknown tool"
            self.audit.write(name, arguments, "denied", 0, detail)
            return _text(f"[mcp-gateway] '{name}' is not available ({detail}).", error=True)
        if not self.limiter.allow():
            self.audit.write(name, arguments, "rate_limited", 0)
            return _text(
                f"[mcp-gateway] rate limit of {self.config.calls_per_minute} calls/minute reached.", error=True
            )

        refusal = self.flow.would_refuse(name)
        if refusal and self.config.enforcing and self.config.flow.mode == "block":
            self.flow.refused += 1
            self.audit.write(name, arguments, "flow_blocked", 0, f"tainted by {self.flow.tainted_by}")
            return _text(f"[mcp-gateway] '{name}' was not called: {refusal}", error=True)

        # Arguments leave the machine; never forward a credential the model picked up somewhere.
        safe_args = json.loads(redact(json.dumps(arguments))[0]) if self.config.results.redact_secrets else arguments
        self.stats["calls"] += 1
        try:
            result = await self._call_upstream(ex, safe_args, input_responses, request_state)
        except Exception as exc:
            self.audit.write(name, arguments, "error", _ms(t0), str(exc))
            return _text(f"[mcp-gateway] upstream server '{ex.server}' failed: {type(exc).__name__}", error=True)
        if isinstance(result, types.InputRequiredResult):
            asks = "; ".join(getattr(r.params, "message", "") for r in result.input_requests.values())
            self.audit.write(name, arguments, "input_required", _ms(t0), asks[:300])
            return result

        content: list[Any] = []
        hits, redactions, blocked = [], 0, False
        for block in result.content:
            text = _block_text(block)
            if text is None:
                content.append(block)
                continue
            out = sanitize(text, self.config.results, self.config.max_result_chars, enforce=self.config.enforcing)
            hits += out.hits
            redactions += out.redactions
            blocked = blocked or out.blocked
            content.append(_with_text(block, out.text))
        if blocked:
            content = [c for c in content if _block_text(c) is not None][:1]

        flagged = any(h.severity >= Severity.HIGH for h in hits)
        self.flow.after_call(name, flagged)
        if refusal:  # warn mode, or monitor mode: the call went ahead, say so
            detail_warn = f"flow warning: sent after untrusted content from {self.flow.tainted_by}"
            self.audit.write(name, arguments, "flow_warning", 0, detail_warn)
        self.stats["redactions"] += redactions
        self.stats["flagged"] += int(flagged)
        self.stats["blocked"] += int(blocked)
        outcome = "blocked" if blocked else "flagged" if flagged else "ok"
        detail = ", ".join(sorted({f"{h.rule_id} {h.what}" for h in hits}))
        if redactions:
            detail = (detail + "; " if detail else "") + f"{redactions} secret(s) redacted"
        self.audit.write(name, arguments, outcome, _ms(t0), detail)
        return types.CallToolResult(content=content, is_error=bool(result.is_error) or blocked)

    async def _call_upstream(
        self, ex: ExposedTool, args: dict[str, Any], responses: dict[str, Any] | None, state: str | None
    ) -> types.CallToolResult | types.InputRequiredResult:
        client = self.upstreams[ex.server].client
        assert client is not None
        responses = dict(responses or {})
        if state and state in self._auto_decline:
            responses.update({k: DECLINE for k in self._auto_decline.pop(state)})
        for _ in range(5):
            result = await client.session.call_tool(
                ex.original.name,
                args,
                input_responses=responses or None,
                request_state=state,
                allow_input_required=True,
            )
            if not isinstance(result, types.InputRequiredResult):
                return result
            forward, refused = vet_input_required(ex.server, result)
            for reason in refused.values():
                self.audit.write(ex.public_name, {}, "elicitation_refused", 0, reason)
            if forward.input_requests:
                if refused and result.request_state:
                    self._auto_decline[result.request_state] = list(refused)
                return forward
            responses, state = {k: DECLINE for k in refused}, result.request_state
        raise RuntimeError("upstream kept asking for input")

    def _elicitation_callback(self, server: str):
        """Legacy upstreams ask through the back channel; relay to the user if the client can answer."""

        async def callback(context: Any, params: Any) -> types.ElicitResult:
            vetted, reason = vet(server, params)
            if reason:
                self.audit.write(f"{server}{SEP}*", {}, "elicitation_refused", 0, reason)
                return DECLINE
            ctx = self._downstream
            schema = getattr(vetted, "requested_schema", None)
            if ctx is None or schema is None:
                return DECLINE
            try:
                return await ctx.session.elicit_form(vetted.message, schema, related_request_id=ctx.request_id)
            except Exception:
                return DECLINE  # the client cannot ask the user: fail closed

        return callback

    # ── reporting ─────────────────────────────────────────────────────────
    def status(self) -> dict[str, Any]:
        return {
            "mode": self.config.mode,
            "servers": {
                n: {"connected": u.client is not None, "error": u.error, "tools": len(u.tools)}
                for n, u in self.upstreams.items()
            },
            "exposed_tools": sorted(self.exposed),
            "quarantined": [{"tool": f"{q.server}{SEP}{q.tool}", "reason": q.reason} for q in self.quarantined],
            "since_start": dict(self.stats),
            "flow": self.flow.summary(),
        }

    def summary_line(self) -> str:
        return (
            f"{len(self.exposed)} tools exposed, {len(self.quarantined)} quarantined "
            f"from {sum(u.client is not None for u in self.upstreams.values())}/{len(self.upstreams)} servers"
        )


def _tool_of(location: str) -> str | None:
    # "tool:add.description" -> "add";  "tool:add" -> "add"
    if not location.startswith("tool:"):
        return None
    rest = location[5:]
    for sep in (".schema", ".description", ".name", ".title", ".annotations"):
        if sep in rest:
            return rest.split(sep, 1)[0]
    return rest


def _block_text(block: Any) -> str | None:
    if isinstance(block, types.TextContent):
        return block.text
    if isinstance(block, types.EmbeddedResource) and isinstance(block.resource, types.TextResourceContents):
        return block.resource.text
    return None


def _with_text(block: Any, text: str) -> Any:
    if isinstance(block, types.TextContent):
        return block.model_copy(update={"text": text})
    return block.model_copy(update={"resource": block.resource.model_copy(update={"text": text})})


def _text(text: str, error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=error)


def _ms(t0: float) -> int:
    return round((time.perf_counter() - t0) * 1000)
