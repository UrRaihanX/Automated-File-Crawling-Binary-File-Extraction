"""Dedicated, rate-limited IPSpeed OpenVPN listing adapter.

The adapter only fetches public links exposed by IPSpeed's listing page. It
honors robots.txt and the site's published download interval, and stops when
an anti-bot/CAPTCHA challenge is detected.
"""
from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from .extractor import BinaryFileExtractor
from .http_client import (
    AntiBotChallengeError,
    CompliantHttpClient,
    RobotsDisallowedError,
)
from .models import ExtractedArtifact, SourceRunReport, utc_now_iso


DEFAULT_LISTING_URL = "https://ipspeed.info/free-openvpn.php"
ALLOWED_HOSTS = {"ipspeed.info", "www.ipspeed.info"}
CHALLENGE_MARKERS = (
    "cf-turnstile",
    "cf-chl-",
    "just a moment",
    "verify you are human",
    "checking your browser",
    "captcha",
)


def parse_ipspeed_listing(html: str, listing_url: str = DEFAULT_LISTING_URL) -> List[Dict[str, Any]]:
    """Parse public .ovpn anchors from IPSpeed's HTML listing.

    Only same-site HTTPS links under /ovpn/ are accepted. Metadata is read
    from the containing table row when available; unknown fields stay empty.
    """
    soup = BeautifulSoup(html, "lxml")
    rows: List[Dict[str, Any]] = []
    seen: Set[str] = set()

    for anchor in soup.find_all("a", href=True):
        href = str(anchor.get("href", "")).strip()
        if not href:
            continue

        url = urljoin(listing_url, href)
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = parsed.path

        if (
            parsed.scheme != "https"
            or host not in ALLOWED_HOSTS
            or not path.lower().startswith("/ovpn/")
            or not path.lower().endswith(".ovpn")
        ):
            continue

        if url in seen:
            continue
        seen.add(url)

        filename = Path(path).name
        row = anchor.find_parent("tr")
        cells = row.find_all(["td", "th"], recursive=False) if row else []
        cell_text = [
            " ".join(cell.stripped_strings).strip()
            for cell in cells
        ]
        row_text = " ".join(row.stripped_strings) if row else " ".join(anchor.stripped_strings)

        country = cell_text[1] if len(cell_text) >= 2 else ""
        if not country:
            country_match = re.search(
                r"^\s*\d+\s+(.+?)\s+\S+\.ovpn\b",
                row_text,
                flags=re.IGNORECASE,
            )
            if country_match:
                country = country_match.group(1).strip()

        uptime_match = re.search(r"(\d+)\s*day\(s\)", row_text, flags=re.IGNORECASE)
        ping_match = re.search(r"(\d+|-)\s*ms\b", row_text, flags=re.IGNORECASE)
        ip_match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\.ovpn$", filename, flags=re.IGNORECASE)

        rows.append({
            "url": url,
            "filename": filename,
            "ip": ip_match.group(1) if ip_match else "",
            "country": country or None,
            "uptime_days": int(uptime_match.group(1)) if uptime_match else None,
            "ping_ms": int(ping_match.group(1)) if ping_match and ping_match.group(1).isdigit() else None,
        })

    return rows


def _ingest_local_snapshots(
    directory: Path,
    source_name: str,
    extractor: BinaryFileExtractor,
    claimed_paths: Set[Path],
) -> Tuple[List[ExtractedArtifact], int]:
    artifacts: List[ExtractedArtifact] = []
    scanned = 0
    if not directory.is_dir():
        return artifacts, scanned

    for path in sorted(directory.rglob("*")):
        if not path.is_file() or path.name.startswith("."):
            continue
        resolved = path.resolve()
        if resolved in claimed_paths:
            continue
        claimed_paths.add(resolved)
        scanned += 1
        try:
            artifacts.extend(extractor.extract_file(path, source_name=source_name))
        except Exception:
            continue
    return artifacts, scanned


def _is_challenge(status_code: int, headers: Dict[str, str], body: bytes) -> bool:
    if headers.get("cf-mitigated", "").lower() == "challenge":
        return True
    if status_code in (403, 429, 503):
        sample = body[:12000].decode("utf-8", errors="ignore").lower()
        return status_code == 429 or any(marker in sample for marker in CHALLENGE_MARKERS) or status_code == 403
    return False


def crawl_ipspeed(
    cfg: Dict[str, Any],
    http: CompliantHttpClient,
    extractor: BinaryFileExtractor,
    claimed_paths: Set[Path],
) -> Tuple[List[ExtractedArtifact], SourceRunReport]:
    """Collect IPSpeed's listed public .ovpn files with a minimum download interval."""
    name = cfg.get("name", "ipspeed")
    listing_url = cfg.get("listing_url", DEFAULT_LISTING_URL)
    local_dir = Path(cfg.get("local_inbox_dir", f"inbox/{name}"))
    interval = max(10.0, float(cfg.get("download_interval_seconds", 11.0)))
    max_downloads = max(0, int(cfg.get("max_downloads", 20)))

    report = SourceRunReport(source=name, source_type=cfg.get("type", "ipspeed"), status="ok", message="")
    artifacts, local_files = _ingest_local_snapshots(local_dir, name, extractor, claimed_paths)
    report.downloaded_files = local_files

    try:
        page = http.get(listing_url, check_robots=True)
        if _is_challenge(page.status_code, page.headers, page.content):
            report.status = "blocked_by_challenge"
            report.message = (
                f"IPSpeed listing returned an anti-bot/access challenge (HTTP {page.status_code}). "
                f"Remote collection stopped; local snapshots in {local_dir}/ were still processed."
            )
            report.details["challenge_status_code"] = page.status_code
            report.extracted_candidates = len(artifacts)
            report.finished_at = utc_now_iso()
            return artifacts, report
        if page.status_code != 200:
            report.status = "error"
            report.message = f"IPSpeed listing returned HTTP {page.status_code}."
            report.extracted_candidates = len(artifacts)
            report.finished_at = utc_now_iso()
            return artifacts, report

        html = page.content.decode("utf-8", errors="replace")
        candidates = parse_ipspeed_listing(html, page.url or listing_url)
        report.discovered_links = len(candidates)
        report.details["listing_url"] = listing_url
        report.details["download_interval_seconds"] = interval

        last_attempt_at: Optional[float] = None
        downloaded_remote = 0
        for item in candidates[:max_downloads]:
            now = time.monotonic()
            if last_attempt_at is not None:
                wait = interval - (now - last_attempt_at)
                if wait > 0:
                    time.sleep(wait)
            last_attempt_at = time.monotonic()

            try:
                result = http.get(item["url"], check_robots=True)
                if _is_challenge(result.status_code, result.headers, result.content):
                    report.details["download_challenge_url"] = item["url"]
                    report.status = "blocked_by_challenge"
                    report.message = (
                        f"IPSpeed challenged a configuration download (HTTP {result.status_code}); "
                        "the adapter stopped instead of attempting to bypass the challenge."
                    )
                    break
                if result.status_code != 200:
                    report.details.setdefault("download_errors", []).append({
                        "filename": item["filename"],
                        "status_code": result.status_code,
                    })
                    continue

                extracted = extractor.extract_bytes(
                    data=result.content,
                    filename=item["filename"],
                    source_name=name,
                    origin=item["url"],
                    metadata={
                        "country": item.get("country"),
                        "country_code": None,
                        "ipspeed_ip": item.get("ip") or None,
                        "uptime_days": item.get("uptime_days"),
                        "ping_ms": item.get("ping_ms"),
                    },
                )
                if not extracted:
                    report.details.setdefault("invalid_configs", []).append(item["filename"])
                    continue

                artifacts.extend(extracted)
                downloaded_remote += 1
                report.downloaded_files += 1

            except (AntiBotChallengeError, RobotsDisallowedError) as exc:
                report.status = "blocked_by_challenge" if isinstance(exc, AntiBotChallengeError) else "disallowed_by_policy"
                report.message = str(exc)
                break
            except Exception as exc:
                report.details.setdefault("download_errors", []).append({
                    "filename": item["filename"],
                    "error": str(exc)[:300],
                })

        if report.status == "ok":
            report.status = "ok" if artifacts else "empty"
            report.message = (
                f"Discovered {len(candidates)} IPSpeed .ovpn link(s), "
                f"downloaded {downloaded_remote}, and processed {local_files} local snapshot file(s)."
            )
        elif artifacts:
            report.message += f" Preserved {len(artifacts)} candidate(s), including local snapshots."

    except AntiBotChallengeError as exc:
        report.status = "blocked_by_challenge"
        report.message = str(exc)
    except RobotsDisallowedError as exc:
        report.status = "disallowed_by_policy"
        report.message = str(exc)
    except Exception as exc:
        report.status = "error"
        report.message = f"IPSpeed collection failed: {exc}"

    report.extracted_candidates = len(artifacts)
    report.finished_at = utc_now_iso()
    return artifacts, report
