"""Modular source crawlers for PublicVPNList, IPSpeed, HuntVPN, VPNGate, and Local Inbox."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from .ai_extractor import FreeAIExtractor
from .extractor import BinaryFileExtractor, extract_candidate_links
from .ipspeed import extract_ipspeed_entries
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


def _resolve_github_zip_url(repo_url: str, http: CompliantHttpClient) -> Optional[str]:
    """Resolve a public GitHub repo URL to its default-branch ZIP archive URL."""
    parsed = urlparse(repo_url)
    if parsed.netloc.lower() not in {"github.com", "www.github.com"}:
        return None
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2:
        return None
    owner, repo = parts[0], parts[1].removesuffix(".git")
    api_url = f"https://api.github.com/repos/{owner}/{repo}"
    try:
        res = http.get(api_url, headers={"Accept": "application/vnd.github+json"}, check_robots=False)
        if res.status_code != 200:
            return None
        info = json.loads(res.content.decode("utf-8", errors="ignore"))
        branch = info.get("default_branch") or "main"
        return f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/{branch}"
    except Exception:
        return None


def crawl_publicvpnlist_api(
    cfg: Dict[str, Any],
    http: CompliantHttpClient,
    extractor: BinaryFileExtractor,
    claimed_paths: Set[Path],
) -> Tuple[List[ExtractedArtifact], SourceRunReport]:
    """Fetch verified OpenVPN records via PublicVPNList's official API v1 / export snapshot.

    Downloads any direct `config_download_url` provided by the API, and for verified
    records whose `source_url` points to a public GitHub `.ovpn` archive (such as
    `9xN/auto-ovpn`), downloads the ZIP archive via BinaryFileExtractor and cross-matches
    each `.ovpn` profile by `(ip, port, proto)` or `config_sha256` to attach live
    PublicVPNList speed, latency, country, and quality score metadata.
    """
    from .ovpn_validator import sanitize_and_parse_ovpn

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

    export_url = cfg.get("export_url", "https://publicvpnlist.com/exports/openvpn-latest.json")
    api_base = cfg.get("api_base", "https://publicvpnlist.com/api/v1").rstrip("/")
    per_page = int(cfg.get("per_page", 100))
    max_pages = int(cfg.get("max_pages", 5))
    resolve_github_sources = bool(cfg.get("resolve_github_sources", True))
    only_verified_matches = bool(cfg.get("only_verified_matches", True))
    auth_headers = {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
    }

    rows: List[Dict[str, Any]] = []
    try:
        # 1. Prefer the single-request official snapshot export (complete dataset, no pagination)
        exp_res = http.get(export_url, headers=auth_headers, check_robots=False)
        if exp_res.status_code == 401:
            report.status = "requires_api_key"
            report.message = f"PublicVPNList API returned HTTP 401 (missing or expired {env_var})."
            report.finished_at = utc_now_iso()
            return artifacts, report
        if exp_res.status_code == 200:
            payload = json.loads(exp_res.content.decode("utf-8", errors="ignore"))
            rows = payload.get("records") or payload.get("data") or []
            report.downloaded_files += 1
        else:
            # Fallback to paginated API v1
            next_url: str | None = f"{api_base}/servers?protocol=openvpn&status=online&per_page={per_page}"
            pages_fetched = 0
            while next_url and pages_fetched < max_pages:
                res = http.get(next_url, headers=auth_headers, check_robots=False)
                if res.status_code == 401:
                    report.status = "requires_api_key"
                    report.message = f"PublicVPNList API returned HTTP 401 (missing or expired {env_var})."
                    report.finished_at = utc_now_iso()
                    return artifacts, report
                if res.status_code != 200:
                    break
                payload = json.loads(res.content.decode("utf-8", errors="ignore"))
                rows.extend(payload.get("data", []))
                pages_fetched += 1
                next_url = payload.get("links", {}).get("next")

        # Index verified PublicVPNList rows by (ip, port, proto) and config_sha256
        by_endpoint: Dict[Tuple[str, int, str], Dict[str, Any]] = {}
        by_sha256: Dict[str, Dict[str, Any]] = {}
        direct_downloads: List[Tuple[str, Dict[str, Any]]] = []
        github_source_urls: Set[str] = set()

        for row in rows:
            if not isinstance(row, dict):
                continue
            ip = str(row.get("ip") or row.get("hostname") or "").strip().lower()
            port = row.get("port")
            proto = str(row.get("transport") or "udp").strip().lower()
            if proto.startswith("tcp"):
                proto = "tcp"
            elif proto.startswith("udp"):
                proto = "udp"
            if ip and isinstance(port, int):
                by_endpoint[(ip, port, proto)] = row
            sha = row.get("config_sha256")
            if isinstance(sha, str) and sha:
                by_sha256[sha.lower()] = row

            dl_url = row.get("config_download_url")
            if isinstance(dl_url, str) and dl_url.startswith(("http://", "https://")):
                direct_downloads.append((dl_url, row))

            src_url = row.get("source_url")
            if resolve_github_sources and isinstance(src_url, str) and "github.com/" in src_url.lower():
                github_source_urls.add(src_url.rstrip("/"))

        report.discovered_links = len(direct_downloads) + len(github_source_urls)
        report.details["verified_catalog_records"] = len(rows)
        report.details["github_upstream_repos"] = sorted(github_source_urls)

        def _row_meta(row: Dict[str, Any]) -> Dict[str, Any]:
            return {
                "publicvpnlist_id": row.get("id"),
                "publicvpnlist_verified": True,
                "upstream_source": row.get("source_name"),
                "country": row.get("country_name") or row.get("country"),
                "country_code": row.get("country_code"),
                "speed_mbps": row.get("speed_mbps"),
                "latency_ms": row.get("latency_ms"),
                "score": row.get("technical_quality_score"),
                "last_checked_at": row.get("last_checked_at"),
            }

        # 2. Download any direct config_download_url links returned by PublicVPNList
        for dl_url, row in direct_downloads:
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
                            metadata=_row_meta(row),
                        )
                    )
            except AntiBotChallengeError:
                report.details["download_challenge_hit"] = True
                break
            except Exception:
                continue

        # 3. Resolve public GitHub ZIP archives referenced by PublicVPNList & cross-match verified rows
        matched_count = 0
        for repo_url in sorted(github_source_urls):
            zip_url = _resolve_github_zip_url(repo_url, http)
            if not zip_url:
                continue
            try:
                zip_res = http.get(zip_url, check_robots=False)
                if zip_res.status_code != 200:
                    continue
                report.downloaded_files += 1
                extracted = extractor.extract_bytes(
                    data=zip_res.content,
                    filename=f"{Path(urlparse(repo_url).path).name}.zip",
                    source_name=name,
                    origin=repo_url,
                )
                for art in extracted:
                    parsed = sanitize_and_parse_ovpn(art.content, strip_dangerous=True)
                    if not parsed:
                        continue
                    _, info = parsed
                    ep_key = (info["remote_host"].lower(), info["port"], info["proto"].lower())
                    matched_row = by_endpoint.get(ep_key)
                    if matched_row is not None:
                        art.metadata.update(_row_meta(matched_row))
                        artifacts.append(art)
                        matched_count += 1
                    elif not only_verified_matches:
                        art.metadata["publicvpnlist_verified"] = False
                        artifacts.append(art)
            except Exception:
                continue

        report.details["verified_ovpn_matched"] = matched_count
        report.extracted_candidates = len(artifacts)
        report.status = "ok" if artifacts else "empty"
        report.message = (
            f"Fetched {len(rows)} live verified records from PublicVPNList official export; "
            f"resolved {len(github_source_urls)} upstream GitHub archive(s) and matched "
            f"{matched_count} verified .ovpn profile(s)."
        )
    except AntiBotChallengeError as exc:
        report.status = "blocked_by_challenge"
        report.message = str(exc)
    except Exception as exc:
        report.status = "error"
        report.message = str(exc)

    report.finished_at = utc_now_iso()
    return artifacts, report



def crawl_ipspeed(
    cfg: Dict[str, Any],
    http: CompliantHttpClient,
    extractor: BinaryFileExtractor,
    claimed_paths: Set[Path],
) -> Tuple[List[ExtractedArtifact], SourceRunReport]:
    """Collect direct IPSpeed .ovpn links from its public HTML table.

    Uses ordinary HTTP requests only. Cloudflare/CAPTCHA challenges are recorded
    and never bypassed. IPSpeed's stated 1-file/10-second ceiling is respected
    with an 11-second gap between successive config downloads.
    """
    name = cfg["name"]
    page_url = cfg.get("url", "https://ipspeed.info/freevpn_openvpn.php")
    interval = max(11.0, float(cfg.get("download_interval_seconds", 11)))
    local_dir = Path(cfg.get("local_inbox_dir", f"inbox/{name}"))
    artifacts, local_files = _ingest_local_dir(local_dir, name, extractor, claimed_paths)
    report = SourceRunReport(source=name, source_type=cfg["type"], status="ok", message="")
    report.downloaded_files = local_files
    report.details["download_interval_seconds"] = interval
    report.details["remote_page"] = page_url

    try:
        page = http.get(page_url, check_robots=True)
        if page.status_code != 200:
            report.status = "blocked_by_challenge" if page.status_code in (403, 429, 503) else "error"
            report.message = f"IPSpeed listing returned HTTP {page.status_code}; no challenge bypass attempted."
            report.extracted_candidates = len(artifacts)
            report.finished_at = utc_now_iso()
            return artifacts, report

        html = page.content.decode("utf-8", errors="replace")
        entries = extract_ipspeed_entries(html, page_url)
        report.discovered_links = len(entries)
        max_downloads = max(0, int(cfg.get("max_downloads", 100)))
        entries = entries[:max_downloads]

        for index, entry in enumerate(entries):
            if index:
                time.sleep(interval)
            try:
                response = http.get(entry["url"], check_robots=True)
                if response.status_code != 200:
                    report.details.setdefault("download_errors", []).append(
                        {"url": entry["url"], "status": response.status_code}
                    )
                    continue
                filename = Path(urlparse(entry["url"]).path).name or "ipspeed.ovpn"
                found = extractor.extract_bytes(
                    data=response.content,
                    filename=filename,
                    source_name=name,
                    origin=entry["url"],
                    metadata={
                        "country": entry.get("country"),
                        "ip_from_listing": entry.get("ip"),
                        "provider": "IPSpeed",
                    },
                )
                report.downloaded_files += 1
                artifacts.extend(found)
            except (AntiBotChallengeError, RobotsDisallowedError) as exc:
                report.details["download_blocked"] = str(exc)
                break
            except Exception as exc:
                report.details.setdefault("download_errors", []).append(
                    {"url": entry["url"], "error": str(exc)}
                )

        report.extracted_candidates = len(artifacts)
        if report.details.get("download_blocked"):
            report.status = "partial" if artifacts else "blocked_by_challenge"
            report.message = f"IPSpeed download stopped by access/rate-limit control: {report.details['download_blocked']}"
        else:
            report.status = "ok" if artifacts else "empty"
            report.message = (
                f"Parsed {report.discovered_links} direct .ovpn link(s), downloaded "
                f"{report.downloaded_files - local_files} remote file(s), and extracted "
                f"{len(artifacts) - len([a for a in artifacts if a.origin_url_or_path.startswith(str(local_dir))])} candidate(s)."
            )
    except AntiBotChallengeError as exc:
        report.status = "partial" if artifacts else "blocked_by_challenge"
        report.message = f"{exc}. No challenge bypass attempted; local snapshots were still processed."
    except RobotsDisallowedError as exc:
        report.status = "partial" if artifacts else "disallowed_by_policy"
        report.message = str(exc)
    except Exception as exc:
        report.status = "partial" if artifacts else "error"
        report.message = str(exc)

    report.extracted_candidates = len(artifacts)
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
