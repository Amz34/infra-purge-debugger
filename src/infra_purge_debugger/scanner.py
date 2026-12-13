"""Deterministic AST, static-analyzer, systemd-scope, and venv reference scanner."""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
}

VENV_REF_PATTERN = re.compile(r"/home/ubuntu/\.venvs/([A-Za-z0-9_.-]+)")
TRUNCATED_MARKER = "...[truncated]"


@dataclass
class AstIssue:
    file_path: str
    issue_type: str
    line: int | None
    detail: str


@dataclass
class ChromeScopeState:
    unit: str
    main_pid: str
    sub_state: str
    result: str
    transient: str
    safe_to_reset: bool


def _iter_files(root: Path, suffix: str) -> list[Path]:
    """Walk directory tree while pruning heavy dependency and VCS folders."""
    matched: list[Path] = []
    if root.is_file():
        return [root] if root.name.endswith(suffix) else []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            if fname.endswith(suffix):
                matched.append(Path(dirpath) / fname)
    return matched


def scan_python_ast(target: str | Path) -> dict[str, Any]:
    """Scan Python files for null-byte corruption, syntax errors, shell=True, and breakpoints."""
    root = Path(target).expanduser().resolve()
    files = _iter_files(root, ".py")
    issues: list[AstIssue] = []

    for fpath in files:
        raw = fpath.read_bytes()
        if b"\x00" in raw:
            issues.append(
                AstIssue(
                    file_path=str(fpath),
                    issue_type="null_byte_corruption",
                    line=None,
                    detail="File contains raw 0x00 null bytes (unexecutable source)",
                )
            )
            continue

        text = raw.decode("utf-8", errors="replace")
        if TRUNCATED_MARKER in text:
            issues.append(
                AstIssue(
                    file_path=str(fpath),
                    issue_type="truncated_file_marker",
                    line=None,
                    detail=f"Contains truncated output marker '{TRUNCATED_MARKER}'",
                )
            )
        try:
            tree = ast.parse(text, filename=str(fpath))
        except SyntaxError as exc:
            issues.append(
                AstIssue(
                    file_path=str(fpath),
                    issue_type="syntax_error",
                    line=exc.lineno,
                    detail=exc.msg,
                )
            )
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = _call_name(node.func)
                if func_name == "breakpoint":
                    issues.append(
                        AstIssue(
                            file_path=str(fpath),
                            issue_type="stray_breakpoint",
                            line=node.lineno,
                            detail="Interactive breakpoint() left in source",
                        )
                    )
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        issues.append(
                            AstIssue(
                                file_path=str(fpath),
                                issue_type="unsafe_shell_true",
                                line=node.lineno,
                                detail=f"subprocess invocation with shell=True ({func_name})",
                            )
                        )

    critical_count = sum(
        1
        for i in issues
        if i.issue_type in {"null_byte_corruption", "syntax_error", "truncated_file_marker"}
    )
    return {
        "target": str(root),
        "files_scanned": len(files),
        "critical_count": critical_count,
        "total_issues": len(issues),
        "issues": [asdict(i) for i in issues],
    }


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_call_name(node.value)}.{node.attr}"
    return "unknown"


def run_tool_json(binary: str, args: list[str], cwd: Path | None = None) -> dict[str, Any]:
    """Execute an installed static analyzer safely with shell=False and bounded timeout."""
    exe = shutil.which(binary)
    if not exe:
        return {"tool": binary, "installed": False, "status": "missing"}
    try:
        proc = subprocess.run(
            [exe, *args],
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=45,
            shell=False,
            check=False,
        )
        return {
            "tool": binary,
            "installed": True,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr[:1000],
        }
    except subprocess.TimeoutExpired:
        return {"tool": binary, "installed": True, "status": "timeout"}


def run_ruff_audit(target: str | Path) -> dict[str, Any]:
    """Run ruff JSON diagnostics targeting high-signal bug and dead-code rules."""
    target_path = Path(target).expanduser().resolve()
    res = run_tool_json(
        "ruff",
        [
            "check",
            "--select",
            "E9,F401,F821,F841,E722,B006,B007",
            "--output-format",
            "json",
            str(target_path),
        ],
    )
    if not res.get("installed") or res.get("status") == "timeout":
        return res
    try:
        findings = json.loads(res.get("stdout") or "[]")
    except json.JSONDecodeError:
        findings = []
    by_code: dict[str, int] = {}
    for item in findings:
        code = item.get("code", "UNKNOWN")
        by_code[code] = by_code.get(code, 0) + 1
    return {
        "tool": "ruff",
        "installed": True,
        "finding_count": len(findings),
        "counts_by_code": by_code,
        "sample_findings": [
            {
                "code": f.get("code"),
                "file": f.get("filename"),
                "line": (f.get("location") or {}).get("row"),
                "message": f.get("message"),
            }
            for f in findings[:25]
        ],
    }


def run_vulture_audit(target: str | Path, min_confidence: int = 80) -> dict[str, Any]:
    """Run vulture dead-code detection with high-confidence threshold."""
    target_path = Path(target).expanduser().resolve()
    res = run_tool_json(
        "vulture",
        [str(target_path), "--min-confidence", str(min_confidence)],
    )
    if not res.get("installed") or res.get("status") == "timeout":
        return res
    lines = [ln.strip() for ln in (res.get("stdout") or "").splitlines() if ln.strip()]
    return {
        "tool": "vulture",
        "installed": True,
        "min_confidence": min_confidence,
        "finding_count": len(lines),
        "sample_findings": lines[:25],
    }


def parse_scope_properties(unit: str, raw_props: str) -> ChromeScopeState:
    """Parse systemd show key=value properties and classify reset safety."""
    props: dict[str, str] = {}
    for line in raw_props.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()

    main_pid = props.get("MainPID", "")
    sub_state = props.get("SubState", "")
    result = props.get("Result", "")
    transient = props.get("Transient", "")

    # Only reset transient Chrome scopes that have no active PIDs attached.
    is_chrome_scope = unit.startswith("app-com.google.Chrome-") and unit.endswith(".scope")
    no_live_pid = main_pid in {"", "0"}
    safe = (
        is_chrome_scope
        and transient == "yes"
        and sub_state == "failed"
        and no_live_pid
        and result in {"success", "resources", "exit-code", "signal", "timeout"}
    )
    return ChromeScopeState(
        unit=unit,
        main_pid=main_pid,
        sub_state=sub_state,
        result=result,
        transient=transient,
        safe_to_reset=safe,
    )


def inspect_failed_chrome_scopes() -> dict[str, Any]:
    """Inspect user systemd failed units and isolate dead Chrome transient scopes."""
    proc = subprocess.run(
        [
            "systemctl",
            "--user",
            "list-units",
            "--state=failed",
            "--no-pager",
            "--plain",
            "--no-legend",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        shell=False,
        check=False,
    )
    if proc.returncode != 0:
        return {"status": "error", "error": proc.stderr.strip(), "scopes": []}

    units = [line.split()[0] for line in proc.stdout.splitlines() if line.strip()]
    scopes: list[ChromeScopeState] = []
    for unit in units:
        show_proc = subprocess.run(
            [
                "systemctl",
                "--user",
                "show",
                unit,
                "-p",
                "MainPID",
                "-p",
                "SubState",
                "-p",
                "Result",
                "-p",
                "Transient",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
            check=False,
        )
        scopes.append(parse_scope_properties(unit, show_proc.stdout))

    resettable = [s.unit for s in scopes if s.safe_to_reset]
    non_chrome = [s.unit for s in scopes if not s.safe_to_reset]
    return {
        "status": "ok",
        "total_failed_units": len(units),
        "resettable_chrome_scopes": len(resettable),
        "other_failed_units": non_chrome,
        "scopes": [asdict(s) for s in scopes],
    }


def reset_exited_chrome_scopes(dry_run: bool = True) -> dict[str, Any]:
    """Reset verified dead Chrome transient scopes without touching live processes."""
    audit = inspect_failed_chrome_scopes()
    targets = [s["unit"] for s in audit["scopes"] if s["safe_to_reset"]]
    if dry_run or not targets:
        return {
            "dry_run": dry_run,
            "before_failed": audit["total_failed_units"],
            "reset_candidates": len(targets),
            "after_failed": audit["total_failed_units"],
            "other_failed_units": audit["other_failed_units"],
        }

    subprocess.run(
        ["systemctl", "--user", "reset-failed", *targets],
        capture_output=True,
        text=True,
        timeout=15,
        shell=False,
        check=False,
    )
    after = inspect_failed_chrome_scopes()
    return {
        "dry_run": False,
        "before_failed": audit["total_failed_units"],
        "reset_executed": len(targets),
        "after_failed": after["total_failed_units"],
        "other_failed_units": after["other_failed_units"],
    }


def map_venv_references(
    venv_root: str | Path | None = None,
    search_dirs: list[str | Path] | None = None,
) -> dict[str, Any]:
    """Map every Python virtual environment against live scripts, systemd units, and crontab."""
    vroot = Path(venv_root).expanduser() if venv_root is not None else (Path.home() / ".venvs")
    try:
        existing_venvs = (
            sorted(p.name for p in vroot.iterdir() if p.is_dir()) if vroot.exists() else []
        )
    except OSError:
        existing_venvs = []

    if search_dirs is None:
        search_dirs = [
            "/home/ubuntu/ops/scripts",
            "/home/ubuntu/ops/bin",
            "/home/ubuntu/ops/filesearch",
            "/home/ubuntu/ops/docgen",
            "/home/ubuntu/.local/bin",
            "/home/ubuntu/.config/systemd/user",
            "/home/ubuntu/agy-argon-home/.gemini/antigravity-cli/scratch/ultra-fde-infra",
        ]

    refs: dict[str, set[str]] = {v: set() for v in existing_venvs}

    # Check active user crontab
    cron_proc = subprocess.run(
        ["crontab", "-l"],
        capture_output=True,
        text=True,
        timeout=10,
        shell=False,
        check=False,
    )
    if cron_proc.returncode == 0:
        for match in VENV_REF_PATTERN.findall(cron_proc.stdout):
            refs.setdefault(match, set()).add("crontab")

    # Scan text files and symlinks (skip binary files cleanly)
    text_exts = {".py", ".sh", ".service", ".timer", ".json", ".yaml", ".yml", ".md", ""}
    for sdir in search_dirs:
        base = Path(sdir).expanduser()
        try:
            if not base.exists():
                continue
        except OSError:
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                if fpath.is_symlink():
                    try:
                        sym_target = os.readlink(fpath)
                        for match in VENV_REF_PATTERN.findall(str(sym_target)):
                            refs.setdefault(match, set()).add(str(fpath))
                    except OSError:
                        pass
                if fpath.suffix not in text_exts:
                    continue
                try:
                    raw = fpath.read_bytes()
                    if b"\x00" in raw[:1024]:
                        continue
                    text = raw.decode("utf-8", errors="ignore")
                except OSError:
                    continue
                for match in VENV_REF_PATTERN.findall(text):
                    refs.setdefault(match, set()).add(str(fpath))

    referenced = {k: sorted(v) for k, v in refs.items() if v}
    unreferenced = sorted(k for k, v in refs.items() if not v)
    return {
        "venv_root": str(vroot),
        "total_venvs": len(existing_venvs),
        "referenced_count": len(referenced),
        "unreferenced_count": len(unreferenced),
        "referenced": referenced,
        "unreferenced_candidates": unreferenced,
    }


def build_purge_manifest(target: str | Path) -> dict[str, Any]:
    """Build a unified static + systemd + venv dependency manifest prior to purging."""
    ast_res = scan_python_ast(target)
    ruff_res = run_ruff_audit(target)
    vulture_res = run_vulture_audit(target)
    scopes_res = inspect_failed_chrome_scopes()
    venv_res = map_venv_references()

    return {
        "target": str(Path(target).expanduser().resolve()),
        "ast_audit": ast_res,
        "ruff_audit": ruff_res,
        "vulture_audit": vulture_res,
        "systemd_chrome_scopes": scopes_res,
        "venv_reference_map": venv_res,
        "gate_summary": {
            "ast_critical_bugs": ast_res["critical_count"],
            "ruff_findings": ruff_res.get("finding_count", 0),
            "vulture_dead_items": vulture_res.get("finding_count", 0),
            "resettable_chrome_scopes": scopes_res.get("resettable_chrome_scopes", 0),
            "unreferenced_venvs": venv_res.get("unreferenced_count", 0),
        },
    }
