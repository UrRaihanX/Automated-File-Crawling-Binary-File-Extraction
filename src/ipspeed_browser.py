"""Optional visible-browser inspection for IPSpeed.

This is a diagnostic/manual workflow. It does not use UC mode, CAPTCHA solvers,
stealth plugins, proxy rotation, or challenge bypass. A challenge is reported and
the browser is left for the user to handle under the site's normal process.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

CHALLENGE_MARKERS = (
    "cf-mitigated",
    "verify you are human",
    "checking your browser",
    "just a moment",
    "security challenge",
    "attention required",
)


def classify_page(title: str, body: str) -> str:
    sample = f"{title}\n{body}".lower()
    return "challenge_required" if any(marker in sample for marker in CHALLENGE_MARKERS) else "page"


def inspect_ipspeed_page(
    url: str = "https://ipspeed.info/freevpn_openvpn.php",
    output_dir: str | Path = "inbox/ipspeed",
    headless: bool = False,
    wait_for_user: bool = False,
) -> dict[str, Any]:
    """Open a visible SeleniumBase browser and save HTML only for a normal page."""
    try:
        from seleniumbase import SB
    except ImportError as exc:
        raise RuntimeError(
            "SeleniumBase is optional. Install it with: pip install -r requirements-browser.txt"
        ) from exc

    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    with SB(browser="chrome", headless=headless) as sb:
        sb.open(url)
        sb.sleep(3)
        title = sb.get_title()
        body = sb.get_text("body")
        status = classify_page(title, body)

        if status == "challenge_required" and wait_for_user and not headless:
            input(
                "A site challenge is visible. Complete any permitted verification manually "
                "in the browser, then press Enter to re-check (no automatic solving). "
            )
            title = sb.get_title()
            body = sb.get_text("body")
            status = classify_page(title, body)

        if status == "challenge_required":
            return {
                "status": status,
                "title": title[:200],
                "html_saved": False,
                "message": "Challenge remains present. No automated bypass was attempted.",
            }

        html_path = output / "ipspeed-page.html"
        html_path.write_text(sb.get_page_source(), encoding="utf-8")
        return {
            "status": "page",
            "title": title[:200],
            "html_saved": True,
            "saved_to": str(html_path),
        }
