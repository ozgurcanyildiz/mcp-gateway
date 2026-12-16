"""Gateway configuration (TOML).

```toml
[gateway]
mode = "enforce"                     # or "monitor": log and annotate, never block
lock = "mcp-gateway.lock.json"       # pinned tool definitions; changed tools are quarantined
audit = "~/.local/state/mcp-gateway/audit.jsonl"
block_metadata_at = "high"           # hide tools whose own metadata has findings this severe
calls_per_minute = 60
max_result_chars = 50000

[policy]
allow = ["*"]                        # glob over "server__tool"
deny = ["*__run_command", "shell__*"]
read_only = false                    # true: expose only tools annotated readOnlyHint

[results]
on_injection = "annotate"            # "annotate" | "block" | "allow"

[flow]
mode = "block"                       # after untrusted input: "block" sending tools | "warn" | "off"
send = ["notes__share"]              # override the classifier where it guesses wrong
trusted = ["docs__*"]
redact_secrets = true
strip_invisible = true

[servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github@2025.4.8"]
env = { GITHUB_TOKEN = "${GITHUB_TOKEN}" }

[servers.docs]
url = "https://docs.example.com/mcp"
```

``${VAR}`` in ``env`` values is expanded from the gateway's own environment, so secrets stay
out of the file.
"""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_vigil.models import ServerSpec, Severity

from .flow import FlowPolicy

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,40}$")
ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ConfigError(Exception):
    pass


@dataclass
class Policy:
    allow: list[str] = field(default_factory=lambda: ["*"])
    deny: list[str] = field(default_factory=list)
    read_only: bool = False


@dataclass
class ResultPolicy:
    on_injection: str = "annotate"
    redact_secrets: bool = True
    strip_invisible: bool = True


@dataclass
class GatewayConfig:
    servers: list[ServerSpec]
    mode: str = "enforce"
    lock: Path | None = None
    audit: Path = field(default_factory=lambda: Path("~/.local/state/mcp-gateway/audit.jsonl").expanduser())
    block_metadata_at: Severity = Severity.HIGH
    calls_per_minute: int = 60
    max_result_chars: int = 50_000
    connect_timeout: float = 30.0
    policy: Policy = field(default_factory=Policy)
    results: ResultPolicy = field(default_factory=ResultPolicy)
    flow: FlowPolicy = field(default_factory=FlowPolicy)

    @property
    def enforcing(self) -> bool:
        return self.mode == "enforce"


def expand_env(value: str, environ: Mapping[str, str] | None = None) -> str:
    env: Mapping[str, str] = os.environ if environ is None else environ
    return ENV_REF.sub(lambda m: env.get(m.group(1), ""), value)


def _strs(value: Any, where: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where} must be a list of strings")
    return value


def _server(name: str, entry: Any, source: str) -> ServerSpec:
    if not NAME_RE.match(name) or "__" in name:
        raise ConfigError(f"servers.{name}: names may use letters, digits, '-' and '_' (no '__'), up to 41 chars")
    if not isinstance(entry, dict):
        raise ConfigError(f"servers.{name} must be a table")
    command, url = entry.get("command"), entry.get("url")
    if bool(command) == bool(url):
        raise ConfigError(f"servers.{name}: set exactly one of 'command' or 'url'")
    env = {str(k): expand_env(str(v)) for k, v in (entry.get("env") or {}).items()}
    headers = {str(k): expand_env(str(v)) for k, v in (entry.get("headers") or {}).items()}
    return ServerSpec(
        name=name,
        source=source,
        command=command,
        args=tuple(_strs(entry.get("args"), f"servers.{name}.args")),
        env=env,
        url=url,
        headers=headers,
        cwd=entry.get("cwd"),
    )


def parse(data: dict[str, Any], source: str = "<config>", base: Path | None = None) -> GatewayConfig:
    base = base or Path.cwd()
    servers_raw = data.get("servers") or {}
    if not isinstance(servers_raw, dict) or not servers_raw:
        raise ConfigError("at least one [servers.<name>] table is required")
    servers = [_server(n, e, source) for n, e in servers_raw.items()]

    gw = data.get("gateway", {})
    mode = gw.get("mode", "enforce")
    if mode not in {"enforce", "monitor"}:
        raise ConfigError("gateway.mode must be 'enforce' or 'monitor'")
    try:
        block_at = Severity.parse(gw.get("block_metadata_at", "high"))
    except ValueError as exc:
        raise ConfigError(f"gateway.block_metadata_at: {exc}") from exc

    def path(value: str | None) -> Path | None:
        if not value:
            return None
        p = Path(value).expanduser()
        return p if p.is_absolute() else base / p

    pol = data.get("policy", {})
    res = data.get("results", {})
    on_injection = res.get("on_injection", "annotate")
    if on_injection not in {"annotate", "block", "allow"}:
        raise ConfigError("results.on_injection must be 'annotate', 'block' or 'allow'")
    cfg = GatewayConfig(
        servers=servers,
        mode=mode,
        lock=path(gw.get("lock")),
        block_metadata_at=block_at,
        calls_per_minute=int(gw.get("calls_per_minute", 60)),
        max_result_chars=int(gw.get("max_result_chars", 50_000)),
        connect_timeout=float(gw.get("connect_timeout", 30)),
        policy=Policy(
            allow=_strs(pol.get("allow"), "policy.allow") or ["*"],
            deny=_strs(pol.get("deny"), "policy.deny"),
            read_only=bool(pol.get("read_only", False)),
        ),
        results=ResultPolicy(
            on_injection=on_injection,
            redact_secrets=bool(res.get("redact_secrets", True)),
            strip_invisible=bool(res.get("strip_invisible", True)),
        ),
    )
    fl = data.get("flow", {})
    flow_mode = fl.get("mode", "block")
    if flow_mode not in {"block", "warn", "off"}:
        raise ConfigError("flow.mode must be 'block', 'warn' or 'off'")
    cfg.flow = FlowPolicy(
        mode=flow_mode,
        untrusted=_strs(fl.get("untrusted"), "flow.untrusted"),
        private=_strs(fl.get("private"), "flow.private"),
        send=_strs(fl.get("send"), "flow.send"),
        trusted=_strs(fl.get("trusted"), "flow.trusted"),
        strict_urls=bool(fl.get("strict_urls", False)),
    )
    if gw.get("audit"):
        cfg.audit = path(gw["audit"])  # type: ignore[assignment]
    if cfg.calls_per_minute < 1 or cfg.max_result_chars < 100:
        raise ConfigError("gateway.calls_per_minute must be >= 1 and max_result_chars >= 100")
    return cfg


def load(path: Path) -> GatewayConfig:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"{path}: not found") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    return parse(data, str(path), path.parent)
