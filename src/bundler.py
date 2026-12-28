"""Deduplicator and single-file bundler for validated OpenVPN profiles."""

from __future__ import annotations

import json
from collections import Counter
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .models import OvpnRecord, SourceRunReport, utc_now_iso


def deduplicate_records(records: List[OvpnRecord]) -> Tuple[List[OvpnRecord], int]:
    """Deduplicate records by (remote_host, port, proto) and config SHA-256.

    Prefers records that contain embedded certificates and richer metadata.
    """
    best_by_endpoint: Dict[str, OvpnRecord] = {}
    seen_hashes = set()
    duplicates = 0

    for rec in records:
        if rec.sha256 in seen_hashes:
            duplicates += 1
            continue
        seen_hashes.add(rec.sha256)

        key = rec.dedupe_key
        existing = best_by_endpoint.get(key)
        if existing is None:
            best_by_endpoint[key] = rec
            continue

        duplicates += 1
        # Prefer record with embedded certs and country code
        existing_score = int(existing.has_embedded_certs) * 2 + int(bool(existing.country_code))
        new_score = int(rec.has_embedded_certs) * 2 + int(bool(rec.country_code))
        if new_score > existing_score:
            best_by_endpoint[key] = rec

    deduped = sorted(
        best_by_endpoint.values(),
        key=lambda r: (
            not bool(r.metadata.get("publicvpnlist_verified")),
            -(r.metadata.get("score") or -1),
            r.source,
            r.country_code or "ZZ",
            r.remote_host,
            r.port,
            r.proto,
        ),
    )
    return deduped, duplicates


def write_single_file_bundle(
    records: List[OvpnRecord],
    reports: List[SourceRunReport],
    output_json_path: Path,
    report_json_path: Path,
    ai_provider_used: str,
    write_text_bundle: bool = False,
    text_bundle_path: Path | None = None,
    write_individual_profiles: bool = True,
    profiles_dir: Path | None = None,
) -> Dict[str, Any]:
    """Write all deduplicated .ovpn profiles into a single unified JSON file."""
    deduped, duplicate_count = deduplicate_records(records)

    by_source = Counter(r.source for r in deduped)
    by_country = Counter(r.country_code or "UNKNOWN" for r in deduped)
    by_proto = Counter(r.proto for r in deduped)

    generated_at = utc_now_iso()
    summary = {
        "generated_at": generated_at,
        "schema_version": "1.0",
        "ai_provider": ai_provider_used,
        "total_profiles": len(deduped),
        "duplicates_removed": duplicate_count,
        "counts_by_source": dict(sorted(by_source.items())),
        "counts_by_proto": dict(sorted(by_proto.items())),
        "counts_by_country": dict(sorted(by_country.items())),
        "sources": [rep.to_dict() for rep in reports],
    }

    profile_files = []
    if write_individual_profiles:
        target_dir = profiles_dir or output_json_path.parent / "ovpn_files"
        target_dir.mkdir(parents=True, exist_ok=True)
        for rec in deduped:
            filename = f"{rec.sha256[:16]}.ovpn"
            destination = target_dir / filename
            if not destination.exists():
                fd, temp_name = tempfile.mkstemp(
                    prefix=f".{filename}.", suffix=".tmp", dir=str(target_dir)
                )
                try:
                    with os.fdopen(fd, "w", encoding="utf-8", newline="\\n") as fh:
                        fh.write(rec.ovpn_config.rstrip() + "\\n")
                    os.chmod(temp_name, 0o600)
                    os.replace(temp_name, destination)
                except Exception:
                    try:
                        os.unlink(temp_name)
                    except OSError:
                        pass
                    raise
            profile_files.append({
                "filename": filename,
                "path": str(destination),
                "sha256": rec.sha256,
                "source": rec.source,
                "remote_host": rec.remote_host,
                "port": rec.port,
                "proto": rec.proto,
            })

    summary["individual_profiles_enabled"] = write_individual_profiles
    summary["individual_profiles_dir"] = (
        str(profiles_dir or output_json_path.parent / "ovpn_files")
        if write_individual_profiles else None
    )
    summary["individual_profiles_written"] = len(profile_files)

    single_file_payload = {
        "meta": summary,
        "profiles": [r.to_dict() for r in deduped],
        "profile_files": profile_files,
    }

    output_json_path.parent.mkdir(parents=True, exist_ok=True)
    output_json_path.write_text(
        json.dumps(single_file_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    report_json_path.parent.mkdir(parents=True, exist_ok=True)
    report_json_path.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    if write_text_bundle and text_bundle_path is not None:
        text_bundle_path.parent.mkdir(parents=True, exist_ok=True)
        chunks = [
            f"# Automated File Crawling & Binary File Extraction — Single-File OVPN Bundle",
            f"# Generated: {generated_at} | Total Profiles: {len(deduped)}",
            "",
        ]
        for rec in deduped:
            chunks.append(
                f"# === BEGIN OVPN | id={rec.id} | source={rec.source} | "
                f"remote={rec.remote_host}:{rec.port}/{rec.proto} | country={rec.country_code or 'XX'} ==="
            )
            chunks.append(rec.ovpn_config.rstrip())
            chunks.append(f"# === END OVPN | id={rec.id} ===")
            chunks.append("")
        text_bundle_path.write_text("\n".join(chunks), encoding="utf-8")

    return summary
