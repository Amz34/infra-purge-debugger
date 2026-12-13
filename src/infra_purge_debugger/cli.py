"""Unified CLI for Enterprise AI Code Debugger and Safe Infrastructure Purging."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from infra_purge_debugger.cdp_probe import probe_url_headless_cdp
from infra_purge_debugger.scanner import (
    build_purge_manifest,
    inspect_failed_chrome_scopes,
    map_venv_references,
    reset_exited_chrome_scopes,
)
from infra_purge_debugger.sdk_bridge import (
    detect_runtime_capabilities,
    generate_ide_and_mcp_bundle,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="infra-purge-debugger",
        description="Enterprise AI Code Debugger and Safe Infrastructure Purge Mesh",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Run AST, static, systemd, and venv purge audit")
    p_audit.add_argument("--target", default=".", help="Target directory or file")
    p_audit.add_argument("--out", default=None, help="Optional JSON manifest output path")
    p_audit.add_argument("--strict", action="store_true", help="Exit non-zero on critical bugs")
    p_audit.add_argument("--json", action="store_true", help="Emit JSON output")

    p_scopes = sub.add_parser("triage-scopes", help="Inspect or reset dead Chrome transient scopes")
    p_scopes.add_argument("--execute", action="store_true", help="Execute reset-failed safely")

    p_cdp = sub.add_parser("cdp-probe", help="Run Headless Chromium CDP diagnostic probe")
    p_cdp.add_argument("--url", required=True, help="Target URL to verify")
    p_cdp.add_argument("--timeout-ms", type=int, default=20000, help="Navigation timeout in ms")

    p_venvs = sub.add_parser("map-venvs", help="Map virtualenv callers across infra scripts")
    p_venvs.add_argument("--venv-root", default=str(Path.home() / ".venvs"), help="Virtualenv root path")

    sub.add_parser("capabilities", help="Report installed debugger CLI, SDK, and browser stack")
    sub.add_parser("ide-config", help="Print IDE DAP and zero-telemetry MCP wiring configs")

    args = parser.parse_args(argv)

    if args.command == "audit":
        result = build_purge_manifest(args.target)
        if args.out:
            out_path = Path(args.out).expanduser().resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps(result, indent=2))
        if args.strict and result["gate_summary"]["ast_critical_bugs"] > 0:
            return 1
        return 0

    if args.command == "triage-scopes":
        res = (
            reset_exited_chrome_scopes(dry_run=False)
            if args.execute
            else inspect_failed_chrome_scopes()
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "cdp-probe":
        res = probe_url_headless_cdp(args.url, timeout_ms=args.timeout_ms)
        print(json.dumps(res, indent=2))
        return 0 if res.get("status") == "ok" else 1

    if args.command == "map-venvs":
        res = map_venv_references(venv_root=args.venv_root)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "capabilities":
        print(json.dumps(detect_runtime_capabilities(), indent=2))
        return 0

    if args.command == "ide-config":
        print(json.dumps(generate_ide_and_mcp_bundle(), indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
