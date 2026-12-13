"""SDK, DAP, SRE, and IDE integration descriptors for enterprise debugging."""

from __future__ import annotations

import importlib.util
import shutil
from pathlib import Path
from typing import Any


def _has_package(pkg_name: str) -> bool:
    try:
        if importlib.util.find_spec(pkg_name) is not None:
            return True
    except (ImportError, ValueError, AttributeError):
        pass
    if pkg_name == "debugpy":
        return shutil.which("debugpy") is not None
    return False


def detect_runtime_capabilities() -> dict[str, Any]:
    """Inspect installed CLI, SDK, MCP, and browser debugging components."""
    binaries = [
        "ruff",
        "vulture",
        "deptry",
        "ast-grep",
        "knip",
        "holmes",
        "mini-swe-agent",
        "chrome-devtools-mcp",
        "cline",
        "claude",
        "codex",
        "gemini",
        "ucli",
    ]
    cli_status = {name: shutil.which(name) for name in binaries}

    antigravity_py = Path.home() / ".venvs/antigravity/bin/python3"
    try:
        antigravity_present = antigravity_py.exists()
    except OSError:
        antigravity_present = False
    return {
        "cli_tools": {k: {"installed": v is not None, "path": v} for k, v in cli_status.items()},
        "sdks": {
            "antigravity_venv_present": antigravity_present,
            "debugpy_in_current_env": _has_package("debugpy"),
            "playwright_in_current_env": _has_package("playwright"),
        },
        "chrome_binary": Path("/usr/bin/google-chrome").exists(),
    }


def generate_ide_and_mcp_bundle(
    chrome_path: str = "/usr/bin/google-chrome",
) -> dict[str, Any]:
    """Generate clean-room IDE launch and MCP wiring configs with zero hardcoded private endpoints."""
    return {
        "vscode_launch": {
            "version": "0.2.0",
            "configurations": [
                {
                    "name": "Python: Debug Script (debugpy)",
                    "type": "debugpy",
                    "request": "launch",
                    "program": "${file}",
                    "console": "integratedTerminal",
                    "justMyCode": False,
                },
                {
                    "name": "Python: Attach DAP",
                    "type": "debugpy",
                    "request": "attach",
                    "connect": {"host": "<TARGET_HOST>", "port": 5678},
                },
                {
                    "name": "Node: Inspect Attach",
                    "type": "node",
                    "request": "attach",
                    "port": 9229,
                },
            ],
        },
        "mcp_servers": {
            "chrome-devtools": {
                "command": shutil.which("chrome-devtools-mcp") or "npx",
                "args": (
                    [
                        "--headless",
                        "--no-usage-statistics",
                        "--no-performance-crux",
                        f"--executablePath={chrome_path}",
                    ]
                    if shutil.which("chrome-devtools-mcp")
                    else [
                        "-y",
                        "chrome-devtools-mcp@1.14.0",
                        "--headless",
                        "--no-usage-statistics",
                        "--no-performance-crux",
                        f"--executablePath={chrome_path}",
                    ]
                ),
            }
        },
    }
