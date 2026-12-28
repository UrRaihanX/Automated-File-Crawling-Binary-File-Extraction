"""Dedicated four-stage IPSpeed .ovpn adapter.

Stages: HTTP fetch -> BeautifulSoup table parsing -> direct .ovpn download -> validation.
The adapter never bypasses robots.txt, CAPTCHA, Cloudflare, or other access controls.
"""
from __future__ import annotations

import ipaddress
import re
import time
from pathlib import PurePosixPath
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from .http_client import AntiBotChallengeError, CompliantHttpClient, RobotsDisallowedError
from .models import ExtractedArtifact, SourceRunReport, utc_now_iso
from .ovpn_validator import sanitize_and_parse_ovpn

IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def _valid_ip(value: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def parse_ipspeed_table(html: str, page_url: str) -> List[Dict[str, str]]:
    """Extract country, IP, and direct .ovpn links from HTML tables."""
    soup = BeautifulSoup(html, "html.parser")
    found: List[Dict[str, str]] = []
    seen: Set[str] = set()

    for table in soup.find_all("table"):
        rows = table.find_all("tr")
        headers: List[str] = []
        for row_index, row in enumerate(rows):
            cells = row.find_all(["th", "td"])
            if not cells:
                continue
            values = [cell.get_text(" ", strip=True) for cell in cells]
            if row.find("th") and not headers:
                headers = [re.sub(r"[^a-z0-9]+", "", v.lower()) for v in values]
                continue

            country = ""
            ip = ""
            for index, value in enumerate(values):
                header = headers[index] if index < len(headers) else ""
                if any(token in header for token in ("country", "nation", "location")):
                    country = value
                if any(token in header for token in ("ip", "server", "host", "address")):
                    candidate = IP_RE.search(value)
                    if candidate:
                        ip = _valid_ip(candidate.group(0)) or ""

            row_text = " ".join(values)
            if not ip:
                candidate = IP_RE.search(row_text)
                if candidate:
                    ip = _valid_ip(candidate.group(0)) or ""

            for anchor in row.find_all("a", href=True):
                href = urljoin(page_url, anchor["href"].strip())
                parsed = urlparse(href)
                if parsed.scheme not in ("http", "https") or ".ovpn" not in parsed.path.lower():
                    continue
                if href in seen:
                    continue
                seen.add(href)
                found.append({"country": country, "ip": ip, "url": href})
    return found


def crawl_ipspeed(
    cfg: Dict[str, Any],
    http: CompliantHttpClient,
) -> Tuple[List[ExtractedArtifact], SourceRunReport]:
    """Run the four explicit IPSpeed stages and return validated artifacts."""
    name = cfg.get("name", "ipspeed")
    page_url = cfg.get("page_url", "https://ipspeed.info/free-openvpn.php")
    interval = max(0.0, float(cfg.get("download_interval_seconds", 11)))
    max_downloads = max(0, int(cfg.get("max_downloads", 100)))
    report = SourceRunReport(source=name, source_type="ipspeed", status="ok", message="")
    artifacts: List[ExtractedArtifact] = []

    # Stage 1: Fetch source HTML.
    try:
        page = http.get(page_url, check_robots=True)
        if page.status_code != 200:
            report.status = "error"
            report.message = f"IPSpeed page returned HTTP {page.status_code}."
            report.finished_at = utc_now_iso()
            return artifacts, report
    except AntiBotChallengeError as exc:
        report.status = "blocked_by_challenge"
        report.message = str(exc)
        report.finished_at = utc_now_iso()
        return artifacts, report
    except RobotsDisallowedError as exc:
        report.status = "disallowed_by_policy"
        report.message = str(exc)
        report.finished_at = utc_now_iso()
        return artifacts, report
    except Exception as exc:
        report.status = "error"
        report.message = f"IPSpeed HTML fetch failed: {exc}"
        report.finished_at = utc_now_iso()
        return artifacts, report

    # Stage 2: Parse HTML tables into country/IP/direct URL rows.
    html = page.content.decode("utf-8", errors="replace")
    rows = parse_ipspeed_table(html, page.url or page_url)
    report.discovered_links = len(rows)
    report.details["pipeline_stages"] = [
        "http_html_fetch", "beautifulsoup_table_parse",
        "http_direct_ovpn_download", "openvpn_config_validation",
    ]
    report.details["parsed_rows"] = len(rows)

    # Stage 3: Download each direct .ovpn URL, respecting a per-file interval.
    previous_download = False
    blocked = False
    for row in rows[:max_downloads]:
        if previous_download and interval:
            time.sleep(interval)
        previous_download = True
        try:
            response = http.get(row["url"], check_robots=True)
            if response.status_code != 200:
                report.details.setdefault("download_errors", []).append(
                    {"url": row["url"], "status": response.status_code}
                )
                continue
        except (AntiBotChallengeError, RobotsDisallowedError) as exc:
            report.details.setdefault("download_errors", []).append(
                {"url": row["url"], "error": str(exc)}
            )
            if isinstance(exc, AntiBotChallengeError):
                blocked = True
                break
            continue
        except Exception as exc:
            report.details.setdefault("download_errors", []).append(
                {"url": row["url"], "error": str(exc)}
            )
            continue

        report.downloaded_files += 1

        # Stage 4: Validate the downloaded payload before accepting it.
        raw_text = response.content.decode("utf-8-sig", errors="replace")
        parsed = sanitize_and_parse_ovpn(raw_text, strip_dangerous=True)
        if parsed is None:
            report.details.setdefault("invalid_downloads", []).append(row["url"])
            continue

        filename = PurePosixPath(urlparse(row["url"]).path).name or "ipspeed.ovpn"
        if not filename.lower().endswith(".ovpn"):
            filename = f"{row['ip'] or 'ipspeed'}.ovpn"
        clean_text, info = parsed
        artifacts.append(
            ExtractedArtifact(
                filename=filename,
                content=clean_text,
                source_name=name,
                origin_url_or_path=row["url"],
                extraction_method="direct",
                metadata={
                    "country": row["country"] or None,
                    "ip_from_table": row["ip"] or None,
                    "remote_host": info["remote_host"],
                    "port": info["port"],
                    "proto": info["proto"],
                    "ipspeed_validated": True,
                },
            )
        )

    report.extracted_candidates = len(artifacts)
    report.status = "blocked_by_challenge" if blocked and not artifacts else (
        "partial" if blocked or report.details.get("download_errors") or report.details.get("invalid_downloads") else (
            "ok" if artifacts else "empty"
        )
    )
    report.message = (
        f"IPSpeed: parsed {len(rows)} table link(s), downloaded "
        f"{report.downloaded_files} file(s), validated {len(artifacts)} OpenVPN config(s)."
    )
    report.finished_at = utc_now_iso()
    return artifacts, report
