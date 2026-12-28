"""Modular source crawlers for PublicVPNList, IPSpeed, HuntVPN, VPNGate, and Local Inbox."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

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



def _publicvpnlist_download_url(row: Dict[str, Any]) -> Optional[str]:
    """Return only an explicit API-provided config URL, never a protected page flow."""
    value = row.get("config_download_url")
    if isinstance(value, str) and value.startswith("https://"):
        return value
    return None


def _publicvpnlist_download_allowed(url: str, allowed_hosts: Set[str]) -> bool:
    """Accept only HTTPS download URLs on explicitly trusted PublicVPNList hosts."""
    try:
        parsed = urlparse(url)
        return parsed.scheme == "https" and parsed.hostname is not None and parsed.hostname.lower() in allowed_hosts
    except (TypeError, ValueError):
        return False


def crawl_publicvpnlist_api(
    cfg: Dict[str, Any],
    http: CompliantHttpClient,
    extractor: BinaryFileExtractor,
    claimed_paths: Set[Path],
) -> Tuple[List[ExtractedArtifact], SourceRunReport]:
    """Fetch verified OpenVPN records via PublicVPNList's official API v1 / export snapshot.

    Downloads available HTTPS config_download_url values from explicitly trusted
    PublicVPNList hosts. Temporary download URLs are never written to output or logs.
    The response must contain a valid OpenVPN profile/archive before it is accepted.
    GitHub source archives remain a separate, optional fallback path.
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
    max_direct_downloads = max(0, int(cfg.get("max_direct_downloads", 200)))
    api_host = (urlparse(api_base).hostname or "").lower()
    export_host = (urlparse(export_url).hostname or "").lower()
    allowed_download_hosts = {
        str(host).strip().lower()
        for host in cfg.get("allowed_download_hosts", [api_host, export_host, "publicvpnlist.com", "www.publicvpnlist.com"])
        if str(host).strip()
    }
    auth_headers = {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
    }

    rows: List[Dict[str, Any]] = []
    api_diagnostics: Dict[str, Any] = {
        "http_statuses": [],
        "pages_fetched": 0,
        "payload_keys": [],
        "fallback_reason": None,
    }
    try:
        # 1. Prefer the documented authenticated API. Explicitly send page=1,
        # per_page<=200, and the documented sort/order parameters.
        next_url: str | None = (
            f"{api_base}/servers?protocol=openvpn&status=online"
            f"&page=1&per_page={min(per_page, 200)}&sort=last_checked&order=desc"
        )
        pages_fetched = 0
        while next_url and pages_fetched < max_pages:
            res = http.get(next_url, headers=auth_headers, check_robots=False)
            api_diagnostics["http_statuses"].append(res.status_code)
            if res.status_code == 401:
                report.status = "requires_api_key"
                report.message = f"PublicVPNList API returned HTTP 401 (missing or expired {env_var})."
                report.details["api"] = api_diagnostics
                report.finished_at = utc_now_iso()
                return artifacts, report
            if res.status_code != 200:
                api_diagnostics["fallback_reason"] = f"API list returned HTTP {res.status_code}"
                break
            payload = json.loads(res.content.decode("utf-8", errors="ignore"))
            if isinstance(payload, dict):
                api_diagnostics["payload_keys"] = sorted(str(key) for key in payload.keys())
            page_rows = payload.get("data", []) if isinstance(payload, dict) else []
            if isinstance(page_rows, list):
                rows.extend(row for row in page_rows if isinstance(row, dict))
            else:
                api_diagnostics["fallback_reason"] = "API response data field was not a list"
                break
            pages_fetched += 1
            api_diagnostics["pages_fetched"] = pages_fetched
            links = payload.get("links", {}) if isinstance(payload, dict) else {}
            next_url = links.get("next") if isinstance(links, dict) else None
        if not rows and not api_diagnostics["fallback_reason"]:
            api_diagnostics["fallback_reason"] = "API returned an empty data list"

        # Fall back to the bulk snapshot only when the authenticated API list
        # returned no records. The snapshot may not include direct config URLs.
        if not rows:
            report.details["api"] = api_diagnostics
            exp_res = http.get(export_url, headers=auth_headers, check_robots=False)
            if exp_res.status_code == 401:
                report.status = "requires_api_key"
                report.message = f"PublicVPNList API returned HTTP 401 (missing or expired {env_var})."
                report.finished_at = utc_now_iso()
                return artifacts, report
            if exp_res.status_code == 200:
                payload = json.loads(exp_res.content.decode("utf-8", errors="ignore"))
                export_rows = payload.get("records") or payload.get("data") or []
                if isinstance(export_rows, list):
                    rows = [row for row in export_rows if isinstance(row, dict)]
                report.downloaded_files += 1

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

            # Both fields are short-lived per-record links; never persist them.
            dl_url = _publicvpnlist_download_url(row)
            if dl_url:
                direct_downloads.append((dl_url, row))

            src_url = row.get("source_url")
            if resolve_github_sources and isinstance(src_url, str) and "github.com/" in src_url.lower():
                github_source_urls.add(src_url.rstrip("/"))

        report.discovered_links = len(direct_downloads) + len(github_source_urls)
        report.details["verified_catalog_records"] = len(rows)
        report.details["config_download_urls_found"] = sum(
            1 for row in rows if isinstance(row.get("config_download_url"), str)
        )
        report.details["temporary_ovpn_urls_found"] = sum(
            1 for row in rows if isinstance(row.get("temporary_ovpn_url"), str)
        )
        report.details["server_page_urls_found"] = sum(
            1 for row in rows if isinstance(row.get("server_page_url"), str)
        )
        # Publish the stable catalog page URLs so maintainers can inspect them manually.
        # Do not fetch protected pages or generate single-use download tokens here.
        report.details["server_page_urls"] = sorted({
            row["server_page_url"] for row in rows
            if isinstance(row.get("server_page_url"), str)
            and row["server_page_url"].startswith("https://")
        })
        report.details["download_page_urls_found"] = sum(
            1 for row in rows if isinstance(row.get("download_page_url"), str)
        )
        report.details["api_record_fields"] = sorted(str(key) for key in rows[0].keys()) if rows else []
        report.details["github_upstream_repos"] = sorted(github_source_urls)

        # A server_page_url is a catalog detail page, not a direct config URL.
        # PublicVPNList's OpenVPN download is a protected, user-initiated flow
        # with a live check and single-use token. Do not scrape its page or
        # automate token creation / bulk mirroring.
        protected_page_rows = [
            row for row in rows
            if not _publicvpnlist_download_url(row)
            and isinstance(row.get("server_page_url"), str)
            and row.get("server_page_url", "").startswith("https://")
        ]

        # One live GET probe of a catalog detail endpoint only. This checks whether
        # server_page_url itself serves an OVPN payload; it never requests a token.
        page_probe: Dict[str, Any] = {"attempted": False}
        if protected_page_rows:
            page_probe["attempted"] = True
            try:
                probe_res = http.get(
                    protected_page_rows[0]["server_page_url"],
                    headers=auth_headers,
                    check_robots=False,
                )
                probe_content_type = str(probe_res.headers.get("Content-Type", ""))
                probe_text = probe_res.content.decode("utf-8", errors="ignore")
                probe_profile = sanitize_and_parse_ovpn(probe_text, strip_dangerous=True)
                probe_json: Dict[str, Any] = {}
                if "json" in probe_content_type.lower() or probe_text.lstrip().startswith(("{", "[")):
                    try:
                        parsed_probe = json.loads(probe_text)
                        if isinstance(parsed_probe, dict):
                            probe_json = parsed_probe
                    except (TypeError, ValueError):
                        pass
                page_probe.update({
                    "http_status": probe_res.status_code,
                    "content_type": probe_content_type,
                    "response_bytes": len(probe_res.content),
                    "payload_kind": "valid_ovpn" if probe_profile is not None else ("json_metadata" if probe_json else "other"),
                    "json_keys": sorted(str(key) for key in probe_json.keys()),
                    "has_config_download_url": isinstance(probe_json.get("config_download_url"), str),
                    "valid_ovpn_profile": probe_profile is not None,
                })
            except Exception as exc:
                page_probe["error"] = type(exc).__name__
        report.details["server_page_live_probe"] = page_probe
        report.details["protected_download_flow"] = {
            "server_pages_available": len(protected_page_rows),
            "automated_page_requests": 1 if page_probe.get("attempted") else 0,
            "automated_token_requests": 0,
            "manual_download_required": bool(protected_page_rows),
            "reason": (
                "server_page_url is a detail page; OpenVPN download requires "
                "PublicVPNList's protected live-check and single-use-token flow. "
                "Automated bulk mirroring is not supported."
            ) if protected_page_rows else None,
        }

        # Keep download telemetry aggregate-only. Never expose temporary URLs or tokens.
        direct_stats = {
            "attempted": 0,
            "downloaded": 0,
            "valid_profiles": 0,
            "invalid_payloads": 0,
            "failed": 0,
            "skipped_untrusted_url": 0,
            "http_statuses": {},
        }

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

        # 2. Download direct config_download_url values. Do not send the API
        # bearer token to an untrusted host, and never persist one-time URLs.
        for dl_url, row in direct_downloads[:max_direct_downloads]:
            if not _publicvpnlist_download_allowed(dl_url, allowed_download_hosts):
                direct_stats["skipped_untrusted_url"] += 1
                continue
            direct_stats["attempted"] += 1
            try:
                download_headers = {"Accept": "application/octet-stream, text/plain, */*"}
                if (urlparse(dl_url).hostname or "").lower() in {api_host, export_host}:
                    download_headers["Authorization"] = f"Bearer {api_key}"
                dl_res = http.get(dl_url, headers=download_headers, check_robots=False)
                status_key = str(dl_res.status_code)
                direct_stats["http_statuses"][status_key] = direct_stats["http_statuses"].get(status_key, 0) + 1
                if dl_res.status_code != 200:
                    direct_stats["failed"] += 1
                    continue
                final_host = (urlparse(dl_res.url).hostname or "").lower()
                if final_host not in allowed_download_hosts:
                    direct_stats["failed"] += 1
                    direct_stats["skipped_untrusted_url"] += 1
                    continue

                fname = Path(urlparse(dl_res.url).path).name or "publicvpnlist.ovpn"
                # Use a stable catalog page/ID as provenance, never the expiring download URL.
                stable_origin = row.get("server_page_url") or f"{api_base}/servers/{row.get('id', '')}"
                candidates = extractor.extract_bytes(
                    data=dl_res.content,
                    filename=fname,
                    source_name=name,
                    origin=str(stable_origin),
                    metadata=_row_meta(row),
                )
                valid_candidates = [
                    item for item in candidates
                    if sanitize_and_parse_ovpn(item.content, strip_dangerous=True) is not None
                ]
                if not valid_candidates:
                    direct_stats["invalid_payloads"] += 1
                    continue
                artifacts.extend(valid_candidates)
                direct_stats["downloaded"] += 1
                direct_stats["valid_profiles"] += len(valid_candidates)
                report.downloaded_files += 1
            except AntiBotChallengeError:
                report.details["download_challenge_hit"] = True
                direct_stats["failed"] += 1
                break
            except Exception:
                direct_stats["failed"] += 1
                continue

        report.details["config_download"] = direct_stats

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
            f"Fetched {len(rows)} live verified PublicVPNList records; "
            f"found {len(direct_downloads)} explicit config download URL(s), "
            f"resolved {len(github_source_urls)} upstream GitHub archive(s), and matched "
            f"{matched_count} verified .ovpn profile(s)."
        )
        if protected_page_rows and not direct_downloads:
            report.message += (
                f" {len(protected_page_rows)} record(s) expose only protected server pages; "
                "manual, user-initiated download is required."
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
