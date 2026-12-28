#!/usr/bin/env python3
"""CLI Orchestrator for Automated File Crawling & Binary File Extraction (.ovpn)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Set

import yaml

from src.ai_extractor import FreeAIExtractor
from src.bundler import write_single_file_bundle
from src.crawlers import (
    crawl_local_inbox,
    crawl_local_snapshot_only,
    crawl_publicvpnlist_api,
    crawl_vpngate_csv,
    crawl_web_ovpn,
)
from src.extractor import BinaryFileExtractor
from src.http_client import CompliantHttpClient
from src.models import OvpnRecord, SourceRunReport
from src.ovpn_validator import artifact_to_record
from src.ipspeed_adapter import crawl_ipspeed, crawl_ipspeed_github_mirror


def load_config(config_path: Path) -> Dict[str, Any]:
    with config_path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def run_pipeline(
    config_path: Path,
    only_sources: Set[str] | None = None,
    ai_provider_override: str | None = None,
    write_text_bundle_override: bool | None = None,
) -> Dict[str, Any]:
    cfg = load_config(config_path)

    crawler_cfg = cfg.get("crawler", {})
    extract_cfg = cfg.get("extraction", {})
    ai_cfg = cfg.get("ai", {})
    out_cfg = cfg.get("output", {})

    http = CompliantHttpClient(
        user_agent=crawler_cfg.get("user_agent", "OneVPN-OVPN-Crawler/1.0"),
        timeout_seconds=int(crawler_cfg.get("timeout_seconds", 20)),
        max_retries=int(crawler_cfg.get("max_retries", 2)),
        rate_limit_delay_seconds=float(crawler_cfg.get("rate_limit_delay_seconds", 1.0)),
        respect_robots_txt=bool(crawler_cfg.get("respect_robots_txt", True)),
        max_download_bytes=int(crawler_cfg.get("max_download_bytes", 25 * 1024 * 1024)),
    )

    extractor = BinaryFileExtractor(
        max_depth=int(extract_cfg.get("max_archive_depth", 4)),
        max_files=int(extract_cfg.get("max_extracted_files", 5000)),
        max_total_bytes=int(extract_cfg.get("max_total_uncompressed_bytes", 100 * 1024 * 1024)),
    )

    ai = FreeAIExtractor(
        provider=ai_provider_override or ai_cfg.get("provider", "auto"),
        max_chars_per_prompt=int(ai_cfg.get("max_chars_per_prompt", 12000)),
    )

    strip_dangerous = bool(extract_cfg.get("strip_dangerous_directives", True))
    all_records: List[OvpnRecord] = []
    reports: List[SourceRunReport] = []
    claimed_paths: Set[Path] = set()

    for src in cfg.get("sources", []):
        name = src.get("name", "unnamed")
        if not src.get("enabled", True):
            continue
        if only_sources and name not in only_sources:
            continue

        src_type = src.get("type", "")
        if src_type == "ipspeed":
            artifacts, report = crawl_ipspeed(src, http, extractor, claimed_paths)
        elif src_type == "ipspeed_github_mirror":
            artifacts, report = crawl_ipspeed_github_mirror(src, http, extractor)
        elif src_type == "publicvpnlist_api":
            artifacts, report = crawl_publicvpnlist_api(src, http, extractor, claimed_paths)
        elif src_type == "web_ovpn":
            artifacts, report = crawl_web_ovpn(src, http, extractor, ai, claimed_paths)
        elif src_type == "local_snapshot_only":
            artifacts, report = crawl_local_snapshot_only(src, extractor, claimed_paths)
        elif src_type == "vpngate_csv":
            artifacts, report = crawl_vpngate_csv(src, http, extractor)
        elif src_type == "local_inbox":
            artifacts, report = crawl_local_inbox(src, extractor, claimed_paths)
        else:
            report = SourceRunReport(
                source=name,
                source_type=src_type,
                status="error",
                message=f"Unsupported source type: {src_type}",
            )
            reports.append(report)
            continue

        valid_count = 0
        for art in artifacts:
            rec = artifact_to_record(art, strip_dangerous=strip_dangerous)
            if rec is None:
                continue
            # Optional Free AI country inference if country_code is missing (bounded)
            if not rec.country_code and ai.enabled and ai.calls_made < 15:
                header_lines = "\n".join(rec.ovpn_config.splitlines()[:20])
                hint = ai.infer_country_from_context(rec.filename, header_lines)
                if hint.get("country_code"):
                    rec.country_code = hint["country_code"]
                if hint.get("country") and not rec.country:
                    rec.country = hint["country"]
            all_records.append(rec)
            valid_count += 1

        report.valid_profiles = valid_count
        reports.append(report)

    single_file_path = Path(out_cfg.get("single_file", "output/collected_ovpn.json"))
    report_file_path = Path(out_cfg.get("report_file", "output/crawl_report.json"))
    text_bundle_path = Path(out_cfg.get("text_bundle", "output/collected_ovpn.bundle.txt"))
    profiles_dir = Path(out_cfg.get("profiles_dir", "output/ovpn_files"))
    write_individual_profiles = bool(out_cfg.get("write_individual_profiles", True))
    write_text_bundle = (
        write_text_bundle_override
        if write_text_bundle_override is not None
        else bool(out_cfg.get("write_text_bundle", False))
    )

    summary = write_single_file_bundle(
        records=all_records,
        reports=reports,
        output_json_path=single_file_path,
        report_json_path=report_file_path,
        ai_provider_used=ai.provider,
        write_text_bundle=write_text_bundle,
        text_bundle_path=text_bundle_path,
        write_individual_profiles=write_individual_profiles,
        profiles_dir=profiles_dir,
    )
    return summary


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Automated File Crawling & Binary File Extraction system for OpenVPN (.ovpn) profiles."
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("sources.yaml"),
        help="Path to sources YAML configuration (default: sources.yaml)",
    )
    parser.add_argument(
        "--sources",
        type=str,
        default="",
        help="Comma-separated list of source names to run (default: all enabled sources)",
    )
    parser.add_argument(
        "--ai-provider",
        type=str,
        default=None,
        choices=["auto", "github_models", "gemini", "groq", "ollama", "none"],
        help="Override free AI provider selection",
    )
    parser.add_argument(
        "--bundle-text",
        action="store_true",
        help="Also emit a single delimited plain-text bundle alongside output/collected_ovpn.json",
    )
    return parser


def main(argv: List[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    only = {s.strip() for s in args.sources.split(",") if s.strip()} if args.sources else None

    summary = run_pipeline(
        config_path=args.config,
        only_sources=only,
        ai_provider_override=args.ai_provider,
        write_text_bundle_override=True if args.bundle_text else None,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
