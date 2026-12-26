"""Modular source crawlers for PublicVPNList, IPSpeed, HuntVPN, VPNGate, and Local Inbox."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from .ai_extractor import FreeAIExtractor
from .extractor import BinaryFileExtractor, extract_candidate_links
from .http_client import AntiBotChallengeError, CompliantHttpClient, RobotsDisallowedError
from .models import ExtractedArtifact, SourceRunReport, utc_now_iso


def _ingest_local_dir(
    directory: Path,
    source_name: str,
    extractor: BinaryFileExtractor,
    claimed_paths: Optional[Set[Path]] = None,
) -> Tuple[List[ExtractedArtifact], int]:
    """Recursively extract .ovpn artifacts from all files in a local directory."""
    if not directory.exists() or not directory.is_dir():
        return [], 0

    artifacts: List[ExtractedArtifact] = []
    files_scanned = 0
    for path in sorted(directory.rglob("*")):
        if not path.is_file() or path.name.startswith("."):
            continue
        resolved = path.resolve()
        if claimed_paths is not None and resolved in claimed_paths:
            continue
        files_scanned += 1
        if claimed_paths is not None:
            claimed_paths.add(resolved)
        try:
            extracted = extractor.extract_file(path, source_name=source_name)
            artifacts.extend(extracted)
        except Exception:
            continue
    return artifacts, files_scanned


def crawl_publicvpnlist_api(
    cfg: Dict[str, Any],
    http: CompliantHttpClient,
    extractor: BinaryFileExtractor,
    claimed_paths: Set[Path],
) -> Tuple[List[ExtractedArtifact], SourceRunReport]:
    """Fetch OpenVPN records via PublicVPNList's official authenticated API v1."""
    name = cfg["name"]
    report = SourceRunReport(source=name, source_type=cfg["type"], status="ok", message="")
    artifacts: List[ExtractedArtifact] = []

    # Also process any local snapshots placed in inbox/publicvpnlist/
    local_dir = Path(cfg.get("local_inbox_dir", f"inbox/{name}"))
    local_arts, local_files = _ingest_local_dir(local_dir, name, extractor, claimed_paths)
    artifacts.extend(local_arts)

    env_var = cfg.get("api_key_env", "PUBLICVPNLIST_API_KEY")
    api_key = os.environ.get(env_var, "").strip()
    if not api_key:
        report.status = "ok" if artifacts else "requires_api_key"
        report.downloaded_files = local_files
        report.extracted_candidates = len(artifacts)
        report.message = (
            f"Set {env_var} with a free 24-hour or permanent API key from "
            "https://publicvpnlist.com/api/protocols/openvpn/ to query the official API v1."
        )
        if local_files:
            report.message += f" Processed {local_files} local snapshot file(s) from {local_dir}."
        report.finished_at = utc_now_iso()
        return artifacts, report

    api_base = cfg.get("api_base", "https://publicvpnlist.com/api/v1").rstrip("/")
    per_page = int(cfg.get("per_page", 100))
    max_pages = int(cfg.get("max_pages", 5))
    auth_headers = {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
    }

    next_url: str | None = f"{api_base}/servers?protocol=openvpn&status=online&per_page={per_page}"
    download_urls: List[Tuple[str, Dict[str, Any]]] = []
    pages_fetched = 0

    try:
        while next_url and pages_fetched < max_pages:
            # Official authenticated API endpoints are explicitly documented for Bearer token usage
            res = http.get(next_url, headers=auth_headers, check_robots=False)
            if res.status_code == 401:
                report.status = "requires_api_key"
                report.message = f"PublicVPNList API returned HTTP 401 (missing or expired {env_var})."
                report.finished_at = utc_now_iso()
                return artifacts, report
            if res.status_code != 200:
                report.status = "error"
                report.message = f"PublicVPNList API returned HTTP {res.status_code}."
                report.finished_at = utc_now_iso()
                return artifacts, report

            payload = json.loads(res.content.decode("utf-8", errors="ignore"))
            rows = payload.get("data", [])
            pages_fetched += 1

            for row in rows:
                if not isinstance(row, dict):
                    continue
                dl_url = row.get("config_download_url")
                if isinstance(dl_url, str) and dl_url.startswith(("http://", "https://")):
                    meta = {
                        "country": row.get("country") or row.get("country_name"),
                        "country_code": row.get("country_code"),
                        "speed_mbps": row.get("speed_mbps"),
                        "latency_ms": row.get("latency_ms"),
                        "score": row.get("technical_quality_score"),
                    }
                    download_urls.append((dl_url, meta))

            next_url = payload.get("links", {}).get("next")

        report.discovered_links = len(download_urls)
        for dl_url, meta in download_urls:
            try:
                dl_res = http.get(dl_url, headers=auth_headers, check_robots=False)
                if dl_res.status_code == 200:
                    report.downloaded_files += 1
                    fname = Path(urlparse(dl_url).path).name or "publicvpnlist.ovpn"
                    artifacts.extend(
                        extractor.extract_bytes(
                            data=dl_res.content,
                            filename=fname,
                            source_name=name,
                            origin=dl_url,
                            metadata=meta,
                        )
                    )
            except AntiBotChallengeError:
                report.details["download_challenge_hit"] = True
                break
            except Exception:
                continue

        report.extracted_candidates = len(artifacts)
        report.status = "ok" if artifacts else "empty"
        report.message = (
            f"Queried {pages_fetched} API page(s), found {len(download_urls)} direct config link(s), "
            f"extracted {len(artifacts)} candidate profile(s)."
        )
    except AntiBotChallengeError as exc:
        report.status = "blocked_by_challenge"
        report.message = str(exc)
    except Exception as exc:
        report.status = "error"
        report.message = str(exc)

    report.finished_at = utc_now_iso()
    return artifacts, report


def crawl_web_ovpn(
    cfg: Dict[str, Any],
    http: CompliantHttpClient,
    extractor: BinaryFileExtractor,
    ai: FreeAIExtractor,
    claimed_paths: Set[Path],
) -> Tuple[List[ExtractedArtifact], SourceRunReport]:
    """Crawl public web pages for .ovpn / archive links with challenge detection & local snapshot support."""
    name = cfg["name"]
    report = SourceRunReport(source=name, source_type=cfg["type"], status="ok", message="")
    artifacts: List[ExtractedArtifact] = []

    # 1. Always ingest any user-provided local snapshots first (e.g., inbox/ipspeed/)
    local_dir = Path(cfg.get("local_inbox_dir", f"inbox/{name}"))
    local_arts, local_files = _ingest_local_dir(local_dir, name, extractor, claimed_paths)
    artifacts.extend(local_arts)

    urls = cfg.get("urls", [])
    blocked_reasons: List[str] = []
    ai_calls_before = ai.calls_made

    for page_url in urls:
        try:
            res = http.get(page_url, check_robots=True)
            if res.status_code != 200:
                blocked_reasons.append(f"{page_url} -> HTTP {res.status_code}")
                continue

            # Extract any inline or embedded configs directly from the page
            page_fname = Path(urlparse(page_url).path).name or "index.html"
            artifacts.extend(
                extractor.extract_bytes(
                    data=res.content,
                    filename=page_fname,
                    source_name=name,
                    origin=page_url,
                )
            )

            html = res.content.decode("utf-8", errors="ignore")
            links = extract_candidate_links(html, page_url)

            # If deterministic link extraction found nothing, ask the Free AI layer
            if not links and ai.enabled:
                ai_links = ai.discover_ovpn_links(html, page_url)
                links = [item["url"] for item in ai_links]

            report.discovered_links += len(links)
            max_downloads = int(cfg.get("max_downloads", 100))
            for link in links[:max_downloads]:
                try:
                    dl = http.get(link, check_robots=True)
                    if dl.status_code == 200:
                        report.downloaded_files += 1
                        fname = Path(urlparse(link).path).name or "profile.ovpn"
                        artifacts.extend(
                            extractor.extract_bytes(
                                data=dl.content,
                                filename=fname,
                                source_name=name,
                                origin=link,
                            )
                        )
                except (AntiBotChallengeError, RobotsDisallowedError) as exc:
                    blocked_reasons.append(str(exc))
                    break
                except Exception:
                    continue

        except AntiBotChallengeError as exc:
            blocked_reasons.append(str(exc))
        except RobotsDisallowedError as exc:
            blocked_reasons.append(str(exc))
        except Exception as exc:
            blocked_reasons.append(f"{page_url}: {exc}")

    report.ai_calls = ai.calls_made - ai_calls_before
    report.extracted_candidates = len(artifacts)
    if blocked_reasons and not artifacts:
        report.status = "blocked_by_challenge"
        report.message = (
            f"Remote fetch blocked ({'; '.join(blocked_reasons)}). "
            f"To include profiles without bypassing anti-bot protections, save browser-downloaded "
            f".ovpn/.zip/.html/.har files into {local_dir}/."
        )
    elif blocked_reasons and artifacts:
        report.status = "partial"
        report.message = (
            f"Extracted {len(artifacts)} candidate(s) (including {local_files} local file(s)); "
            f"remote notice: {'; '.join(blocked_reasons)}"
        )
    else:
        report.status = "ok" if artifacts else "empty"
        report.message = f"Extracted {len(artifacts)} candidate profile(s) from {name}."

    report.finished_at = utc_now_iso()
    return artifacts, report


def crawl_local_snapshot_only(
    cfg: Dict[str, Any],
    extractor: BinaryFileExtractor,
    claimed_paths: Set[Path],
) -> Tuple[List[ExtractedArtifact], SourceRunReport]:
    """Honor explicit no-automated-scraping site policies; process only user-saved local files."""
    name = cfg["name"]
    local_dir = Path(cfg.get("local_inbox_dir", f"inbox/{name}"))
    policy_notice = cfg.get(
        "policy_notice",
        "Automated scraping is disabled for this source out of respect for site policy.",
    ).strip()

    artifacts, local_files = _ingest_local_dir(local_dir, name, extractor, claimed_paths)
    status = "ok" if artifacts else "disallowed_by_policy"
    msg = (
        f"Processed {local_files} local file(s) from {local_dir}/ ({len(artifacts)} candidate(s)). {policy_notice}"
        if local_files
        else policy_notice
    )

    report = SourceRunReport(
        source=name,
        source_type=cfg["type"],
        status=status,
        message=msg,
        downloaded_files=local_files,
        extracted_candidates=len(artifacts),
        details={"site_url": cfg.get("site_url"), "local_inbox_dir": str(local_dir)},
        finished_at=utc_now_iso(),
    )
    return artifacts, report


def crawl_vpngate_csv(
    cfg: Dict[str, Any],
    http: CompliantHttpClient,
    extractor: BinaryFileExtractor,
) -> Tuple[List[ExtractedArtifact], SourceRunReport]:
    """Fetch public Base64-encoded OpenVPN profiles from VPN Gate's academic CSV feed."""
    name = cfg["name"]
    url = cfg.get("url", "https://www.vpngate.net/api/iphone/")
    max_configs = int(cfg.get("max_configs", 100))
    report = SourceRunReport(source=name, source_type=cfg["type"], status="ok", message="")
    artifacts: List[ExtractedArtifact] = []

    try:
        res = http.get(url, check_robots=False)
        if res.status_code != 200:
            report.status = "error"
            report.message = f"VPNGate CSV returned HTTP {res.status_code}"
            report.finished_at = utc_now_iso()
            return artifacts, report

        report.downloaded_files = 1
        extracted = extractor.extract_bytes(
            data=res.content,
            filename="vpngate.csv",
            source_name=name,
            origin=url,
        )
        artifacts = extracted[:max_configs] if max_configs > 0 else extracted
        report.extracted_candidates = len(artifacts)
        report.status = "ok" if artifacts else "empty"
        report.message = f"Extracted {len(artifacts)} Base64 .ovpn profile(s) from VPNGate public CSV."
    except AntiBotChallengeError as exc:
        report.status = "blocked_by_challenge"
        report.message = str(exc)
    except Exception as exc:
        report.status = "error"
        report.message = str(exc)

    report.finished_at = utc_now_iso()
    return artifacts, report


def crawl_local_inbox(
    cfg: Dict[str, Any],
    extractor: BinaryFileExtractor,
    claimed_paths: Set[Path],
) -> Tuple[List[ExtractedArtifact], SourceRunReport]:
    """Recursively scan inbox/ for any remaining user-supplied archives or .ovpn files."""
    name = cfg["name"]
    root = Path(cfg.get("path", "inbox"))
    artifacts, files_scanned = _ingest_local_dir(root, name, extractor, claimed_paths)
    report = SourceRunReport(
        source=name,
        source_type=cfg["type"],
        status="ok" if artifacts else "empty",
        message=f"Scanned {files_scanned} unclaimed file(s) in {root}/, extracted {len(artifacts)} candidate(s).",
        downloaded_files=files_scanned,
        extracted_candidates=len(artifacts),
        finished_at=utc_now_iso(),
    )
    return artifacts, report
