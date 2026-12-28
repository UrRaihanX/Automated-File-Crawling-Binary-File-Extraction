"""IPSpeed adapter integrated with the shared compliant crawler pipeline.

Only public, directly linked IPSpeed-hosted .ovpn files are considered.
Cloudflare/CAPTCHA challenges and access-denied responses stop remote collection.
"""
from __future__ import annotations

import ipaddress
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from .extractor import BinaryFileExtractor
from .http_client import AntiBotChallengeError, CompliantHttpClient, RobotsDisallowedError
from .models import ExtractedArtifact, SourceRunReport, utc_now_iso

_IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def _header(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", value.lower()).strip()


def _ip(value: str) -> str | None:
    match = _IP_RE.search(value)
    if not match:
        return None
    try:
        return str(ipaddress.ip_address(match.group(0)))
    except ValueError:
        return None


def extract_ipspeed_entries(html: str, page_url: str) -> list[dict[str, Any]]:
    """Extract unique direct .ovpn links from table rows on the supplied page."""
    page_host = (urlparse(page_url).hostname or "").lower()
    if urlparse(page_url).scheme != "https" or not page_host:
        return []

    soup = BeautifulSoup(html, "lxml")
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()

    for table in soup.find_all("table"):
        for row in table.find_all("tr"):
            cells = row.find_all(["td", "th"])
            if not cells:
                continue

            headers = [_header(cell.get_text(" ", strip=True)) for cell in table.find_all("th")]
            texts = [cell.get_text(" ", strip=True) for cell in cells]
            country_idx = next((i for i, h in enumerate(headers) if "country" in h or "location" in h), None)
            ip_idx = next((i for i, h in enumerate(headers) if h == "ip" or "ip address" in h), None)

            link_url = None
            for anchor in row.find_all("a", href=True):
                candidate = urljoin(page_url, anchor["href"].strip())
                parsed = urlparse(candidate)
                link_label = anchor.get_text(" ", strip=True).lower()
                download_hint = (
                    parsed.path.lower().endswith(".ovpn")
                    or ".ovpn" in link_label
                    or bool(anchor.get("download"))
                )
                if (
                    parsed.scheme == "https"
                    and (parsed.hostname or "").lower() == page_host
                    and download_hint
                    and not parsed.username
                    and not parsed.password
                ):
                    link_url = candidate
                    break

            if not link_url or link_url in seen:
                continue

            country = texts[country_idx] if country_idx is not None and country_idx < len(texts) else None
            ip_value = _ip(texts[ip_idx]) if ip_idx is not None and ip_idx < len(texts) else None
            if not ip_value:
                ip_value = next((value for text in texts if (value := _ip(re.sub(r"\\.ovpn$", "", text, flags=re.IGNORECASE)))), None)
            if not country:
                for cell in cells:
                    image = cell.find("img")
                    if image and (image.get("alt") or image.get("title")):
                        country = image.get("alt") or image.get("title")
                        break

            seen.add(link_url)
            entries.append({"country": country.strip() if country else None, "ip": ip_value, "url": link_url})

    return entries


def _ingest_local_snapshots(
    directory: Path,
    source: str,
    extractor: BinaryFileExtractor,
    claimed_paths: set[Path],
) -> tuple[list[ExtractedArtifact], int]:
    artifacts: list[ExtractedArtifact] = []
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
            artifacts.extend(extractor.extract_file(path, source_name=source))
        except (OSError, ValueError):
            continue
    return artifacts, scanned


def crawl_ipspeed(
    cfg: dict[str, Any],
    http: CompliantHttpClient,
    extractor: BinaryFileExtractor,
    claimed_paths: set[Path],
) -> tuple[list[ExtractedArtifact], SourceRunReport]:
    """Fetch IPSpeed's public listing and explicitly linked configs with strict pacing."""
    name = cfg.get("name", "ipspeed")
    page_url = cfg.get("url", "https://ipspeed.info/free-openvpn.php")
    interval = max(11.0, float(cfg.get("download_interval_seconds", 11)))
    max_downloads = max(0, int(cfg.get("max_downloads", 50)))
    local_dir = Path(cfg.get("local_inbox_dir", f"inbox/{name}"))

    report = SourceRunReport(source=name, source_type="ipspeed", status="ok", message="")
    artifacts, local_files = _ingest_local_snapshots(local_dir, name, extractor, claimed_paths)
    report.downloaded_files = local_files
    report.details.update({
        "listing_url": page_url,
        "download_interval_seconds": interval,
        "local_snapshot_files": local_files,
        "challenge_bypass": False,
    })

    try:
        page = http.get(page_url, check_robots=True)
        if page.status_code == 403:
            report.status = "blocked_by_challenge"
            report.message = "IPSpeed returned HTTP 403. Remote collection stopped; no challenge bypass attempted."
        elif page.status_code != 200:
            report.status = "error"
            report.message = f"IPSpeed listing returned HTTP {page.status_code}."
        else:
            html = page.content.decode("utf-8", errors="replace")
            entries = extract_ipspeed_entries(html, page.url)
            report.discovered_links = len(entries)
            report.details["download_limit"] = max_downloads
            report.details["skipped_over_limit"] = max(0, len(entries) - max_downloads)

            previous_download = 0.0
            for entry in entries[:max_downloads]:
                elapsed = time.monotonic() - previous_download if previous_download else interval
                if previous_download and elapsed < interval:
                    time.sleep(interval - elapsed)

                try:
                    response = http.get(entry["url"], check_robots=True)
                    previous_download = time.monotonic()
                    if response.status_code == 403:
                        report.details["access_blocked"] = "HTTP 403"
                        break
                    if response.status_code != 200:
                        report.details.setdefault("download_errors", []).append({
                            "status": response.status_code,
                            "url_host": urlparse(entry["url"]).hostname,
                        })
                        continue

                    # Some IPSpeed rows point to an IPSpeed server/detail page rather
                    # than the final .ovpn payload. Resolve only download links on
                    # the same IPSpeed origin; never follow third-party hosts.
                    final = urlparse(response.url)
                    allowed_host = (urlparse(page_url).hostname or "").lower()
                    if final.scheme != "https" or (final.hostname or "").lower() != allowed_host:
                        report.details.setdefault("download_errors", []).append({
                            "reason": "redirect_outside_allowed_origin",
                            "url_host": final.hostname,
                        })
                        continue

                    payload = response
                    content_type = response.headers.get("content-type", "").lower()
                    looks_html = "html" in content_type or response.content[:256].lstrip().lower().startswith((b"<!doctype html", b"<html"))
                    if looks_html:
                        detail_soup = BeautifulSoup(response.content.decode("utf-8", errors="replace"), "lxml")
                        detail_link = None
                        for anchor in detail_soup.find_all("a", href=True):
                            candidate = urljoin(response.url, anchor["href"].strip())
                            parsed_candidate = urlparse(candidate)
                            label = anchor.get_text(" ", strip=True).lower()
                            hint = (
                                parsed_candidate.path.lower().endswith(".ovpn")
                                or ".ovpn" in label
                                or bool(anchor.get("download"))
                                or "download" in label
                            )
                            if (
                                parsed_candidate.scheme == "https"
                                and (parsed_candidate.hostname or "").lower() == allowed_host
                                and hint
                                and not parsed_candidate.username
                                and not parsed_candidate.password
                            ):
                                detail_link = candidate
                                break
                        if not detail_link:
                            report.details.setdefault("detail_pages_without_direct_config", 0)
                            report.details["detail_pages_without_direct_config"] += 1
                            continue
                        payload = http.get(detail_link, check_robots=True)
                        if payload.status_code != 200:
                            report.details.setdefault("download_errors", []).append({
                                "status": payload.status_code,
                                "url_host": urlparse(detail_link).hostname,
                            })
                            continue
                        final = urlparse(payload.url)
                        if final.scheme != "https" or (final.hostname or "").lower() != allowed_host:
                            report.details.setdefault("download_errors", []).append({
                                "reason": "config_redirect_outside_allowed_origin",
                                "url_host": final.hostname,
                            })
                            continue

                    filename = Path(final.path).name or "ipspeed.ovpn"
                    found = extractor.extract_bytes(
                        data=payload.content,
                        filename=filename if filename.lower().endswith(".ovpn") else "ipspeed.ovpn",
                        source_name=name,
                        origin=payload.url,
                        metadata={
                            "country": entry.get("country"),
                            "ip_from_listing": entry.get("ip"),
                            "provider": "IPSpeed",
                            "listing_url": page_url,
                            "server_page_url": entry["url"],
                            "direct_download_url": payload.url,
                        },
                    )
                    if found:
                        artifacts.extend(found)
                        report.downloaded_files += 1
                    else:
                        report.details.setdefault("invalid_downloads", 0)
                        report.details["invalid_downloads"] += 1

                except (AntiBotChallengeError, RobotsDisallowedError) as exc:
                    report.details["remote_stop_reason"] = {
                        "status_code": getattr(exc, "status_code", None),
                        "reason": getattr(exc, "reason", type(exc).__name__),
                    }
                    break
                except Exception as exc:
                    report.details.setdefault("download_errors", []).append({
                        "error": type(exc).__name__,
                    })

            if report.details.get("remote_stop_reason") or report.details.get("access_blocked"):
                report.status = "partial" if artifacts else "blocked_by_challenge"
                report.message = "IPSpeed remote downloads stopped by an access-control or rate-limit response."
            else:
                report.status = "ok" if artifacts else "empty"
                report.message = (
                    f"Discovered {report.discovered_links} direct links; "
                    f"downloaded {report.downloaded_files - local_files} remote file(s); "
                    f"extracted {len(artifacts)} candidate(s)."
                )

    except AntiBotChallengeError as exc:
        report.status = "partial" if artifacts else "blocked_by_challenge"
        report.message = (
            f"Remote access stopped ({getattr(exc, 'status_code', 'challenge')}: "
            f"{getattr(exc, 'reason', type(exc).__name__)}). "
            "Local snapshots were still processed; no challenge bypass attempted."
        )
    except RobotsDisallowedError as exc:
        report.status = "partial" if artifacts else "disallowed_by_policy"
        report.message = str(exc)
    except Exception as exc:
        report.status = "partial" if artifacts else "error"
        report.message = f"IPSpeed collection failed: {type(exc).__name__}: {str(exc)[:240]}"

    report.extracted_candidates = len(artifacts)
    report.finished_at = utc_now_iso()
    return artifacts, report


def crawl_ipspeed_github_mirror(
    cfg: dict[str, Any],
    http: CompliantHttpClient,
    extractor: BinaryFileExtractor,
) -> tuple[list[ExtractedArtifact], SourceRunReport]:
    """Download IPSpeed-attributed .ovpn snapshots from a public GitHub mirror.

    This is explicitly a third-party snapshot fallback, not a live IPSpeed endpoint.
    Only files under the repository's [IPSPEED] directories are accepted.
    """
    import json
    from urllib.parse import quote

    name = cfg.get("name", "ipspeed_github_mirror")
    api_url = cfg.get(
        "tree_api_url",
        "https://api.github.com/repos/gr33n37/ovpn/git/trees/main?recursive=1",
    )
    raw_base = cfg.get(
        "raw_base_url",
        "https://raw.githubusercontent.com/gr33n37/ovpn/main/",
    )
    path_prefix = cfg.get("path_prefix", "[IPSPEED] ")
    max_downloads = max(0, int(cfg.get("max_downloads", 400)))
    interval = max(1.0, float(cfg.get("download_interval_seconds", 1.1)))
    report = SourceRunReport(
        source=name,
        source_type="ipspeed_github_mirror",
        status="ok",
        message="",
    )
    artifacts: list[ExtractedArtifact] = []
    report.details.update({
        "mirror_repository": "gr33n37/ovpn",
        "upstream_attribution": "IPSpeed",
        "snapshot_not_live": True,
        "path_prefix": path_prefix,
        "download_interval_seconds": interval,
        "challenge_bypass": False,
    })

    try:
        tree_response = http.get(api_url, check_robots=True)
        if tree_response.status_code != 200:
            report.status = "error"
            report.message = f"GitHub mirror tree API returned HTTP {tree_response.status_code}."
            report.finished_at = utc_now_iso()
            return artifacts, report

        tree_data = json.loads(tree_response.content.decode("utf-8", errors="replace"))
        tree_items = tree_data.get("tree", [])
        paths = sorted({
            item.get("path", "")
            for item in tree_items
            if item.get("type") == "blob"
            and item.get("path", "").startswith(path_prefix)
            and item.get("path", "").lower().endswith(".ovpn")
        })
        report.discovered_links = len(paths)
        report.details["skipped_over_limit"] = max(0, len(paths) - max_downloads)

        previous_download = 0.0
        for path in paths[:max_downloads]:
            if previous_download:
                elapsed = time.monotonic() - previous_download
                if elapsed < interval:
                    time.sleep(interval - elapsed)

            encoded_path = quote(path, safe="/")
            file_url = urljoin(raw_base, encoded_path)
            parsed_file = urlparse(file_url)
            if (
                parsed_file.scheme != "https"
                or parsed_file.hostname != "raw.githubusercontent.com"
                or parsed_file.username
                or parsed_file.password
            ):
                report.details.setdefault("rejected_urls", 0)
                report.details["rejected_urls"] += 1
                continue

            try:
                response = http.get(file_url, check_robots=True)
                previous_download = time.monotonic()
                if response.status_code != 200:
                    report.details.setdefault("download_errors", []).append({
                        "path": path,
                        "status": response.status_code,
                    })
                    continue

                final_url = urlparse(response.url)
                if final_url.scheme != "https" or final_url.hostname != "raw.githubusercontent.com":
                    report.details.setdefault("download_errors", []).append({
                        "path": path,
                        "reason": "redirect_outside_raw_github",
                    })
                    continue

                found = extractor.extract_bytes(
                    data=response.content,
                    filename=Path(path).name,
                    source_name=name,
                    origin=file_url,
                    metadata={
                        "provider": "IPSpeed",
                        "mirror_repository": "gr33n37/ovpn",
                        "mirror_path": path,
                        "mirror_snapshot": True,
                        "live_from_provider": False,
                    },
                )
                if found:
                    artifacts.extend(found)
                    report.downloaded_files += 1
                    report.extracted_candidates += len(found)
                else:
                    report.details.setdefault("invalid_profiles", 0)
                    report.details["invalid_profiles"] += 1

            except (AntiBotChallengeError, RobotsDisallowedError) as exc:
                report.details["remote_stop_reason"] = {
                    "status_code": getattr(exc, "status_code", None),
                    "reason": getattr(exc, "reason", type(exc).__name__),
                }
                break
            except Exception as exc:
                report.details.setdefault("download_errors", []).append({
                    "path": path,
                    "error": type(exc).__name__,
                })

        if report.details.get("remote_stop_reason"):
            report.status = "partial" if artifacts else "blocked_by_challenge"
            report.message = "GitHub mirror download stopped by an access-control response."
        else:
            report.status = "ok" if artifacts else "empty"
            report.message = (
                f"Found {report.discovered_links} IPSpeed-attributed mirror files; "
                f"downloaded {report.downloaded_files}; extracted {len(artifacts)} profile(s). "
                "These are mirror snapshots, not live IPSpeed downloads."
            )

    except (AntiBotChallengeError, RobotsDisallowedError) as exc:
        report.status = "blocked_by_challenge" if isinstance(exc, AntiBotChallengeError) else "disallowed_by_policy"
        report.message = str(exc)
    except Exception as exc:
        report.status = "error"
        report.message = f"IPSpeed mirror collection failed: {type(exc).__name__}: {str(exc)[:200]}"

    report.finished_at = utc_now_iso()
    return artifacts, report
