#!/usr/bin/env python3
"""One-request-at-a-time IPSpeed live smoke test. Never bypasses site challenges."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.http_client import AntiBotChallengeError, CompliantHttpClient, RobotsDisallowedError
from src.ipspeed_adapter import extract_ipspeed_entries

URL = "https://ipspeed.info/free-openvpn.php"


def main() -> int:
    client = CompliantHttpClient(
        user_agent="OneVPN-AuthorizedCollector/1.0 (+https://github.com/UrRaihanX/Automated-File-Crawling-Binary-File-Extraction)",
        timeout_seconds=25,
        max_retries=0,
        rate_limit_delay_seconds=11,
        respect_robots_txt=True,
        max_download_bytes=2 * 1024 * 1024,
    )
    report = {"listing_url": URL, "listing_status": None, "challenge": False,
              "direct_links_found": 0, "first_download_status": None,
              "download_validated": False, "result": "not_run"}
    try:
        page = client.get(URL, check_robots=True)
        report["listing_status"] = page.status_code
        report["content_type"] = page.headers.get("content-type")
        if page.status_code != 200:
            report["result"] = f"listing_http_{page.status_code}"
            print(json.dumps(report, indent=2))
            return 2

        entries = extract_ipspeed_entries(page.content.decode("utf-8", errors="replace"), page.url)
        report["direct_links_found"] = len(entries)
        if not entries:
            report["result"] = "no_direct_ovpn_links_in_listing_html"
            print(json.dumps(report, indent=2))
            return 3

        first = entries[0]
        report["first_link_host"] = urlparse(first["url"]).hostname
        response = client.get(first["url"], check_robots=True)
        report["first_download_status"] = response.status_code
        report["download_content_type"] = response.headers.get("content-type")
        if response.status_code == 200:
            from src.extractor import BinaryFileExtractor
            candidates = BinaryFileExtractor().extract_bytes(
                response.content,
                filename="live-test.ovpn",
                source_name="ipspeed",
                origin=URL,
                metadata={"country": first.get("country"), "ip_from_listing": first.get("ip")},
            )
            report["download_validated"] = bool(candidates)
            report["result"] = "download_and_ovpn_validation_succeeded" if candidates else "downloaded_but_not_valid_ovpn"
        else:
            report["result"] = f"download_http_{response.status_code}"
        print(json.dumps(report, indent=2))
        return 0 if report["download_validated"] else 4

    except AntiBotChallengeError as exc:
        report.update({"challenge": True, "result": "challenge_blocked",
                       "http_status": exc.status_code, "reason": exc.reason})
    except RobotsDisallowedError:
        report["result"] = "robots_disallowed"
    except Exception as exc:
        report["result"] = "error"
        report["error_type"] = type(exc).__name__
        report["error"] = str(exc)[:240]

    print(json.dumps(report, indent=2))
    return 5


if __name__ == "__main__":
    raise SystemExit(main())
