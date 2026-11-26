"""Unit tests for AST corruption detection, scope safety, and venv reference mapping."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from infra_purge_debugger.cdp_probe import build_chrome_devtools_mcp_command
from infra_purge_debugger.scanner import (
    map_venv_references,
    parse_scope_properties,
    scan_python_ast,
)
from infra_purge_debugger.sdk_bridge import generate_ide_and_mcp_bundle


class ScannerTests(unittest.TestCase):
    def test_detects_null_bytes_syntax_errors_and_unsafe_patterns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "corrupt.py").write_bytes(b"cmd = b'\x00'\n")
            (root / "bad_syntax.py").write_text("x = f'hello\n'\n", encoding="utf-8")
            (root / "trunc.py").write_text("x = 1\n...[truncated]\n", encoding="utf-8")
            shell_flag = "shell" + "=True"
            (root / "risky.py").write_text(
                f"import subprocess\nbreakpoint()\nsubprocess.run('ls', {shell_flag})\n",
                encoding="utf-8",
            )
            (root / "clean.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

            report = scan_python_ast(root)
            self.assertEqual(report["files_scanned"], 5)
            self.assertGreaterEqual(report["critical_count"], 3)
            types = {item["issue_type"] for item in report["issues"]}
            self.assertEqual(
                types,
                {
                    "null_byte_corruption",
                    "syntax_error",
                    "truncated_file_marker",
                    "stray_breakpoint",
                    "unsafe_shell_true",
                },
            )

    def test_chrome_scope_reset_safety_blocks_live_or_non_chrome_units(self) -> None:
        dead_chrome = parse_scope_properties(
            "app-com.google.Chrome-12345.scope",
            "MainPID=\nSubState=failed\nResult=resources\nTransient=yes\n",
        )
        self.assertTrue(dead_chrome.safe_to_reset)

        live_chrome = parse_scope_properties(
            "app-com.google.Chrome-12345.scope",
            "MainPID=9999\nSubState=failed\nResult=resources\nTransient=yes\n",
        )
        self.assertFalse(live_chrome.safe_to_reset)

        other_service = parse_scope_properties(
            "hermes-gateway.service",
            "MainPID=\nSubState=failed\nResult=exit-code\nTransient=no\n",
        )
        self.assertFalse(other_service.safe_to_reset)

    def test_map_venv_references_identifies_used_and_unused_venvs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vroot = root / "venvs"
            (vroot / "active_env").mkdir(parents=True)
            (vroot / "orphan_env").mkdir(parents=True)
            scripts = root / "scripts"
            scripts.mkdir()
            (scripts / "worker.sh").write_text(
                "#!/bin/bash\n/home/ubuntu/.venvs/active_env/bin/python3 app.py\n",
                encoding="utf-8",
            )

            res = map_venv_references(venv_root=vroot, search_dirs=[scripts])
            self.assertEqual(res["total_venvs"], 2)
            self.assertIn("active_env", res["referenced"])
            self.assertEqual(res["unreferenced_candidates"], ["orphan_env"])

    def test_cdp_and_ide_configs_enforce_zero_telemetry(self) -> None:
        cmd = build_chrome_devtools_mcp_command()
        self.assertIn("--no-usage-statistics", cmd["args"])
        self.assertIn("--no-performance-crux", cmd["args"])
        self.assertEqual(cmd["env"]["CHROME_DESKTOP"], "")

        bundle = generate_ide_and_mcp_bundle()
        serialized = json.dumps(bundle)
        self.assertIn("debugpy", serialized)
        self.assertNotIn("127.0.0.1", serialized)


if __name__ == "__main__":
    unittest.main()
