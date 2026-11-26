"""Headless Chromium CDP live verification probe and zero-telemetry MCP builder."""

from __future__ import annotations

import asyncio
import os
import shutil
from typing import Any


def build_chrome_devtools_mcp_command(
    chrome_path: str = "/usr/bin/google-chrome",
    headless: bool = True,
) -> dict[str, Any]:
    """Return a clean, zero-telemetry chrome-devtools-mcp launch spec."""
    args = [
        "--no-usage-statistics",
        "--no-performance-crux",
        f"--executablePath={chrome_path}",
    ]
    if headless:
        args.append("--headless")

    binary = shutil.which("chrome-devtools-mcp") or "npx"
    if binary == "npx":
        full_args = ["-y", "chrome-devtools-mcp@1.14.0", *args]
    else:
        full_args = args

    return {
        "command": binary,
        "args": full_args,
        "env": {"CHROME_DESKTOP": ""},
    }


async def _run_cdp_probe(url: str, chrome_path: str, timeout_ms: int) -> dict[str, Any]:
    from playwright.async_api import async_playwright

    console_errors: list[str] = []
    page_errors: list[str] = []
    failed_requests: list[dict[str, Any]] = []

    # Least-privilege allowlist prevents token leakage and transient Chrome scopes.
    env = {
        "PATH": os.getenv("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.getenv("HOME", "/tmp"),
        "CHROME_DESKTOP": "",
    }
    for opt_key in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
        opt_val = os.getenv(opt_key)
        if opt_val:
            env[opt_key] = opt_val

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            executable_path=chrome_path,
            headless=True,
            env=env,
            args=[
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
            ],
        )
        try:
            context = await browser.new_context(viewport={"width": 1280, "height": 800})
            page = await context.new_page()
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "response",
                lambda resp: failed_requests.append({"url": resp.url, "status": resp.status})
                if resp.status >= 400
                else None,
            )
            response = await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            metrics = await page.evaluate(
                """() => ({
                    title: document.title,
                    totalElements: document.querySelectorAll('*').length,
                    shadowHostCount: Array.from(document.querySelectorAll('*')).filter(
                        el => Boolean(el.shadowRoot)
                    ).length,
                    linksCount: document.links.length
                })"""
            )
            return {
                "status": "ok",
                "url": page.url,
                "http_status": response.status if response else None,
                "metrics": metrics,
                "console_error_count": len(console_errors),
                "page_error_count": len(page_errors),
                "failed_request_count": len(failed_requests),
                "console_errors": console_errors[:10],
                "page_errors": page_errors[:10],
                "failed_requests": failed_requests[:10],
            }
        finally:
            await browser.close()


def probe_url_headless_cdp(
    url: str,
    chrome_path: str = "/usr/bin/google-chrome",
    timeout_ms: int = 20000,
) -> dict[str, Any]:
    """Verify a URL in Headless Chromium and report console, page, and network errors."""
    try:
        return asyncio.run(_run_cdp_probe(url, chrome_path, timeout_ms))
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "url": url, "error": str(exc)}
