#!/usr/bin/env python3
"""One-shot live IPSpeed smoke test. Makes at most one config download."""
from __future__ import annotations

import json
import sys
from pathlib import Path

# Make repository root importable when this file is run directly by Actions.
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.http_client import CompliantHttpClient
from src.ipspeed import crawl_ipspeed


def main() -> int:
    cfg = {
        "name": "ipspeed-live-smoke-test",
        "page_url": "https://ipspeed.info/free-openvpn.php",
        "download_interval_seconds": 0,
        "max_downloads": 1,
    }
    http = CompliantHttpClient(
        user_agent="OneVPN-OVPN-Crawler/1.0 (+https://github.com/UrRaihanX/Automated-File-Crawling-Binary-File-Extraction)",
        timeout_seconds=20,
        max_retries=1,
        rate_limit_delay_seconds=1.0,
        respect_robots_txt=True,
        max_download_bytes=25 * 1024 * 1024,
    )
    artifacts, report = crawl_ipspeed(cfg, http)
    result = {
        "source": "IPSpeed",
        "page_url": cfg["page_url"],
        "status": report.status,
        "message": report.message,
        "discovered_direct_ovpn_links": report.discovered_links,
        "files_downloaded": report.downloaded_files,
        "valid_openvpn_configs": len(artifacts),
        "pipeline_stages": report.details.get("pipeline_stages", []),
        "download_errors": report.details.get("download_errors", []),
        "invalid_downloads": report.details.get("invalid_downloads", []),
        "finished_at": report.finished_at,
    }
    Path("output").mkdir(exist_ok=True)
    Path("output/ipspeed-live-report.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    if not artifacts:
        print("LIVE_TEST_RESULT=NO_VALID_CONFIG_COLLECTED", file=sys.stderr)
        return 2
    print("LIVE_TEST_RESULT=SUCCESS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
