"""Core data models for extracted OpenVPN profiles and crawl telemetry."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class ExtractedArtifact:
    """Raw candidate extracted from a binary archive, HTTP response, or text blob."""

    filename: str
    content: str
    source_name: str
    origin_url_or_path: str
    extraction_method: str  # direct, zip, tar, gzip, bzip2, xz, base64, har, inline, ai
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class OvpnRecord:
    """Validated, sanitized, and normalized OpenVPN profile record."""

    id: str
    source: str
    origin: str
    filename: str
    extraction_method: str
    remote_host: str
    port: int
    proto: str
    country: Optional[str]
    country_code: Optional[str]
    auth_required: bool
    has_embedded_certs: bool
    sha256: str
    collected_at: str
    ovpn_config: str
    ovpn_base64: str
    stripped_directives: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def dedupe_key(self) -> str:
        return f"{self.remote_host.lower()}:{self.port}:{self.proto.lower()}"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SourceRunReport:
    """Transparent telemetry for each configured source."""

    source: str
    source_type: str
    status: str  # ok, partial, blocked_by_challenge, requires_api_key, disallowed_by_policy, error, empty
    message: str
    discovered_links: int = 0
    downloaded_files: int = 0
    extracted_candidates: int = 0
    valid_profiles: int = 0
    ai_calls: int = 0
    started_at: str = field(default_factory=utc_now_iso)
    finished_at: str = field(default_factory=utc_now_iso)
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
