"""mcp-gateway command line: run, check, pin, init."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import anyio
from mcp_vigil.config import ConfigError as VigilConfigError
from mcp_vigil.config import parse_config
from mcp_vigil.models import Severity
from mcp_vigil.rules.pinning import load_lock, write_lock

from . import __version__
from .config import NAME_RE, ConfigError, load
from .gateway import Gateway
from .server import build_server

DEFAULT_CONFIG = "mcp-gateway.toml"


def _load(path: Path):
    try:
        return load(path)
    except ConfigError as exc:
        print(f"mcp-gateway: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


def cmd_run(args: argparse.Namespace) -> int:
    config = _load(args.config)
    server = build_server(config)

    async def serve() -> None:
        from mcp.server.stdio import stdio_server

        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())

    anyio.run(serve)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import os

    import uvicorn

    from .http import TOKEN_ENV, build_app, is_loopback

    config = _load(args.config)
    token = os.environ.get(TOKEN_ENV)
    if not token and not is_loopback(args.host):
        print(
            f"mcp-gateway: set {TOKEN_ENV} to serve on {args.host}; without it only loopback is allowed",
            file=sys.stderr,
        )
        return 2
    try:
        app = build_app(build_server(config), args.host, token)
    except ValueError as exc:
        print(f"mcp-gateway: {exc}", file=sys.stderr)
        return 2
    print(
        f"mcp-gateway: http://{args.host}:{args.port}/mcp ({'token required' if token else 'no token'})",
        file=sys.stderr,
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


async def _started(config) -> Gateway:
    gw = Gateway(config)
    await gw.start()
    return gw


def cmd_check(args: argparse.Namespace) -> int:
    config = _load(args.config)

    async def go() -> int:
        gw = await _started(config)
        try:
            status = gw.status()
            if args.json:
                status["findings"] = [f.as_dict() for f in gw.findings]
                print(json.dumps(status, indent=2, ensure_ascii=False))
            else:
                print(f"mode: {config.mode}    {gw.summary_line()}\n")
                for name, s in status["servers"].items():
                    state = f"{s['tools']} tools" if s["connected"] else f"NOT CONNECTED ({s['error']})"
                    print(f"  {name:<20} {state}")
                print("\nexposed:")
                for t in status["exposed_tools"]:
                    print(f"  + {t}")
                if status["quarantined"]:
                    print("\nquarantined:")
                    for q in status["quarantined"]:
                        print(f"  - {q['tool']:<40} {q['reason']}")
                fl = status["flow"]
                if fl["mode"] != "off" and fl["sending_tools"]:
                    print(f"\nflow control ({fl['mode']}): after any of these returns untrusted content")
                    print("  " + ", ".join(fl["untrusted_input_tools"] or ["(none)"]))
                    print("these sending tools are locked for the rest of the session:")
                    print("  " + ", ".join(fl["sending_tools"]))
                    if fl["url_tools_left_open"]:
                        print("left open (they only send through the URL they fetch; set flow.strict_urls to lock):")
                        print("  " + ", ".join(fl["url_tools_left_open"]))
                notable = [f for f in gw.findings if f.severity >= Severity.MEDIUM]
                if notable:
                    print("\nfindings (medium and above):")
                    for f in sorted(notable, key=lambda f: -f.severity):
                        print(f"  {f.severity.label.upper():<8} {f.rule_id} [{f.server}] {f.location}: {f.title}")
            return 1 if gw.quarantined else 0
        finally:
            await gw.close()

    return anyio.run(go)


def cmd_pin(args: argparse.Namespace) -> int:
    config = _load(args.config)
    if config.lock is None:
        print("mcp-gateway: set gateway.lock in the config first", file=sys.stderr)
        return 2

    async def go() -> int:
        gw = await _started(config)
        try:
            inventories = [u.inventory for u in gw.upstreams.values() if u.inventory is not None]
            write_lock(config.lock, inventories, load_lock(config.lock))
            print(
                f"pinned {len(inventories)} server(s), {sum(len(i.tools) for i in inventories)} tools -> {config.lock}"
            )
            return 0
        finally:
            await gw.close()

    return anyio.run(go)


def cmd_verify_audit(args: argparse.Namespace) -> int:
    from .audit import verify

    try:
        ok, count, info = verify(args.path)
    except FileNotFoundError:
        print(f"mcp-gateway: {args.path}: not found", file=sys.stderr)
        return 2
    if ok:
        print(f"ok: {count} records, chain intact. head {info}")
        print("Keep the head hash elsewhere to detect records cut off the end later.")
        return 0
    print(f"TAMPERED: {info} ({count} records verified before it)")
    return 1


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def cmd_init(args: argparse.Namespace) -> int:
    try:
        specs = parse_config(args.source)
    except VigilConfigError as exc:
        print(f"mcp-gateway: {exc}", file=sys.stderr)
        return 2
    if not specs:
        print(f"mcp-gateway: no servers in {args.source}", file=sys.stderr)
        return 2
    out = args.output
    if out.exists() and not args.force:
        print(f"mcp-gateway: {out} exists (use --force)", file=sys.stderr)
        return 2
    lines = [
        f"# Generated by mcp-gateway {__version__} from {args.source}",
        "[gateway]",
        'mode = "enforce"',
        'lock = "mcp-gateway.lock.json"',
        'block_metadata_at = "high"',
        "",
        "[policy]",
        'allow = ["*"]',
        "deny = []",
        "read_only = false",
        "",
        "[results]",
        'on_injection = "annotate"',
        "",
        "[flow]",
        'mode = "block"         # lock sending tools once untrusted content has been read',
        "",
    ]
    for spec in specs:
        name = spec.name.replace(":", "-").replace(".", "-").replace("__", "_")
        if not NAME_RE.match(name):
            name = "server" + str(len(lines))
        lines.append(f"[servers.{name}]")
        if spec.url:
            lines.append(f"url = {_toml_str(spec.url)}")
        else:
            lines.append(f"command = {_toml_str(spec.command or '')}")
            lines.append("args = [" + ", ".join(_toml_str(a) for a in spec.args) + "]")
            if spec.cwd:
                lines.append(f"cwd = {_toml_str(spec.cwd)}")
        if spec.env:
            lines.append("env = { " + ", ".join(f"{_toml_str(k)} = {_toml_str(v)}" for k, v in spec.env.items()) + " }")
        if spec.headers:
            pairs = ", ".join(f"{_toml_str(k)} = {_toml_str(v)}" for k, v in spec.headers.items())
            lines.append("headers = { " + pairs + " }")
        lines.append("")
    out.write_text("\n".join(lines), encoding="utf-8")
    client = {"mcpServers": {"gateway": {"command": "mcp-gateway", "args": ["run", "-c", str(out.resolve())]}}}
    print(f"wrote {out} with {len(specs)} server(s).")
    print("Next: review it, run `mcp-gateway check` and `mcp-gateway pin`, then replace the servers in your")
    print("client config with this single entry:\n")
    print(json.dumps(client, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mcp-gateway", description="Security gateway for MCP servers.")
    p.add_argument("--version", action="version", version=f"mcp-gateway {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def with_config(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("-c", "--config", type=Path, default=Path(DEFAULT_CONFIG))

    r = sub.add_parser("run", help="serve the gateway over stdio (what your MCP client launches)")
    with_config(r)
    sv = sub.add_parser("serve", help="serve the gateway over Streamable HTTP (for remote or shared use)")
    with_config(sv)
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8766)
    c = sub.add_parser("check", help="connect to every upstream and show what would be exposed or quarantined")
    with_config(c)
    c.add_argument("--json", action="store_true")
    pn = sub.add_parser("pin", help="record the current tool definitions in the lock file")
    with_config(pn)
    va = sub.add_parser("verify-audit", help="check that the audit log's hash chain is intact")
    va.add_argument("path", type=Path)
    i = sub.add_parser("init", help="create a gateway config from an existing MCP client config")
    i.add_argument("--from", dest="source", type=Path, required=True)
    i.add_argument("-o", "--output", type=Path, default=Path(DEFAULT_CONFIG))
    i.add_argument("--force", action="store_true")

    args = p.parse_args(argv)
    return {
        "run": cmd_run,
        "serve": cmd_serve,
        "check": cmd_check,
        "pin": cmd_pin,
        "init": cmd_init,
        "verify-audit": cmd_verify_audit,
    }[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
