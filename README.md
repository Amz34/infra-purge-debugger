# Infra Purge Debugger

**Enterprise AI Code Debugger, Runtime Evidence Mesh, and Fail-Closed Infrastructure Purge Verifier**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://python.org)
[![CI](https://img.shields.io/badge/CI-GitHub_Actions-2088FF.svg)](.github/workflows/ci.yml)

---

## Architecture Overview

![Enterprise AI Code Debugger and Safe Infra Purge Mesh](assets/architecture-overview.svg)

`infra-purge-debugger` prevents production outages during large-scale VM, script, and virtual-environment cleanups by enforcing a four-layer verification pipeline:

1. **Zero-Token Static Gate:** AST null-byte & syntax verification, `ruff`, `vulture`, `deptry`, `knip`, and `ast-grep`.
2. **Runtime Evidence Layer:** Read-only SRE incident diagnosis ([HolmesGPT](https://github.com/HolmesGPT/holmesgpt)), live Headless Chromium CDP auditing ([ChromeDevTools/chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp)), and DAP breakpoint inspection ([microsoft/debugpy](https://github.com/microsoft/debugpy)).
3. **Agent & IDE Remediation Mesh:** [OpenHands Software Agent SDK](https://github.com/OpenHands/software-agent-sdk), [mini-swe-agent](https://github.com/SWE-agent/mini-swe-agent), and [Cline](https://github.com/cline/cline) IDE/CLI approval gates.
4. **Fail-Closed Cutover:** Cross-referenced virtualenv caller graphs, safe transient systemd scope triage, and automated CI regression verification.

---

## Quick Start

```bash
# 1. Inspect installed CLI, SDK, and Headless Chromium capabilities
infra-purge-debugger capabilities

# 2. Run full AST, Ruff, Vulture, systemd scope, and venv reference audit
infra-purge-debugger audit --target /path/to/repo --out purge_manifest.json

# 3. Preview failed Chrome transient scopes safely (read-only)
infra-purge-debugger triage-scopes

# 4. Reset only verified dead transient Chrome scopes (0 live PIDs)
infra-purge-debugger triage-scopes --execute

# 5. Probe a web endpoint via Headless Chromium CDP
infra-purge-debugger cdp-probe --url https://example.com

# 6. Export IDE DAP and zero-telemetry MCP configurations
infra-purge-debugger ide-config
```

---

## Safety Guarantees

- **Zero Blind Deletions:** Virtual environments and scripts are mapped across crontabs, systemd units, and active service wrappers before flagging candidates.
- **Scope Reset Isolation:** Only transient `app-com.google.Chrome-*.scope` units with `SubState=failed` and empty `MainPID` are eligible for reset.
- **Zero-Telemetry Browser Mode:** Enforces `--no-usage-statistics`, `--no-performance-crux`, and `CHROME_DESKTOP=""` to avoid spawning orphaned user scopes.

## Testing

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
