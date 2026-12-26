"""OpenVPN (.ovpn) profile validation, security sanitization, and normalization."""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple

from .models import ExtractedArtifact, OvpnRecord, utc_now_iso

REMOTE_RE = re.compile(
    r"^\s*remote\s+([^\s#;]+)(?:\s+(\d{1,5}))?(?:\s+(tcp|udp|tcp-client|udp4|udp6|tcp4|tcp6|tcp4-client|tcp6-client))?",
    re.IGNORECASE,
)
PROTO_RE = re.compile(r"^\s*proto\s+(tcp|udp|tcp-client|udp4|udp6|tcp4|tcp6|tcp4-client|tcp6-client)\b", re.IGNORECASE)
PORT_RE = re.compile(r"^\s*port\s+(\d{1,5})\b", re.IGNORECASE)
RPORT_RE = re.compile(r"^\s*rport\s+(\d{1,5})\b", re.IGNORECASE)

# Directives that can execute arbitrary shell commands or load native plugins on a client.
DANGEROUS_DIRECTIVES = {
    "script-security",
    "up",
    "down",
    "route-up",
    "route-pre-down",
    "ipchange",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "auth-user-pass-verify",
    "tls-verify",
    "plugin",
    "setenv",
    "setenv-safe",
}

CORE_OVPN_MARKERS = (
    "remote ",
    "dev ",
    "proto ",
    "client",
    "<ca>",
    "<cert>",
    "<key>",
    "<tls-auth>",
    "<tls-crypt>",
)


def looks_like_ovpn(text: str) -> bool:
    """Fast heuristic check to determine whether a text blob is an OpenVPN config."""
    if not text or len(text) < 25:
        return False
    lowered = text.lower()
    if "remote " not in lowered:
        return False
    hits = sum(1 for marker in CORE_OVPN_MARKERS if marker in lowered)
    return hits >= 2


def normalize_proto(raw_proto: Optional[str]) -> str:
    if not raw_proto:
        return "udp"
    p = raw_proto.strip().lower()
    if p.startswith("tcp"):
        return "tcp"
    if p.startswith("udp"):
        return "udp"
    return "udp"


def sanitize_and_parse_ovpn(
    raw_text: str,
    strip_dangerous: bool = True,
) -> Optional[Tuple[str, Dict[str, Any]]]:
    """Validate and sanitize an OpenVPN profile.

    Returns (clean_text, parsed_info) or None if invalid.
    """
    if not raw_text:
        return None

    # Normalize line endings and strip NUL bytes
    normalized = raw_text.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not looks_like_ovpn(normalized):
        return None

    clean_lines: List[str] = []
    stripped_directives: List[str] = []

    remote_host: Optional[str] = None
    remote_port: Optional[int] = None
    remote_proto: Optional[str] = None
    global_proto: Optional[str] = None
    global_port: Optional[int] = None
    auth_required = False
    in_xml_block = False

    for line in normalized.split("\n"):
        stripped = line.strip()

        if stripped.startswith("<") and not stripped.startswith("</") and stripped.endswith(">"):
            in_xml_block = True
            clean_lines.append(line)
            continue
        if stripped.startswith("</") and stripped.endswith(">"):
            in_xml_block = False
            clean_lines.append(line)
            continue

        if in_xml_block:
            clean_lines.append(line)
            continue

        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            clean_lines.append(line)
            continue

        directive = stripped.split(None, 1)[0].lower()

        if strip_dangerous and directive in DANGEROUS_DIRECTIVES:
            stripped_directives.append(directive)
            continue

        if directive == "auth-user-pass":
            auth_required = True

        m_remote = REMOTE_RE.match(line)
        if m_remote and remote_host is None:
            remote_host = m_remote.group(1).strip()
            if m_remote.group(2):
                port_val = int(m_remote.group(2))
                if 1 <= port_val <= 65535:
                    remote_port = port_val
            if m_remote.group(3):
                remote_proto = m_remote.group(3)

        m_proto = PROTO_RE.match(line)
        if m_proto and global_proto is None:
            global_proto = m_proto.group(1)

        m_port = PORT_RE.match(line) or RPORT_RE.match(line)
        if m_port and global_port is None:
            port_val = int(m_port.group(1))
            if 1 <= port_val <= 65535:
                global_port = port_val

        clean_lines.append(line)

    if not remote_host or remote_host.lower() in {"localhost", "127.0.0.1", "0.0.0.0", "::1"}:
        return None

    final_port = remote_port or global_port or 1194
    final_proto = normalize_proto(remote_proto or global_proto)
    clean_text = "\n".join(clean_lines).strip() + "\n"
    lowered_clean = clean_text.lower()
    has_certs = any(tag in lowered_clean for tag in ("<ca>", "<cert>", "<key>", "<tls-auth>", "<tls-crypt>"))

    return clean_text, {
        "remote_host": remote_host,
        "port": final_port,
        "proto": final_proto,
        "auth_required": auth_required,
        "has_embedded_certs": has_certs,
        "stripped_directives": sorted(set(stripped_directives)),
    }


def artifact_to_record(
    artifact: ExtractedArtifact,
    strip_dangerous: bool = True,
) -> Optional[OvpnRecord]:
    """Convert an ExtractedArtifact into a validated OvpnRecord."""
    parsed = sanitize_and_parse_ovpn(artifact.content, strip_dangerous=strip_dangerous)
    if parsed is None:
        return None

    clean_text, info = parsed
    sha256 = hashlib.sha256(clean_text.encode("utf-8")).hexdigest()
    b64 = base64.b64encode(clean_text.encode("utf-8")).decode("ascii")
    record_id = f"{artifact.source_name}_{info['remote_host']}_{info['port']}_{info['proto']}_{sha256[:8]}"

    country = artifact.metadata.get("country")
    country_code = artifact.metadata.get("country_code")
    if isinstance(country_code, str):
        country_code = country_code.strip().upper()[:2] or None

    return OvpnRecord(
        id=record_id,
        source=artifact.source_name,
        origin=artifact.origin_url_or_path,
        filename=artifact.filename,
        extraction_method=artifact.extraction_method,
        remote_host=info["remote_host"],
        port=info["port"],
        proto=info["proto"],
        country=country,
        country_code=country_code,
        auth_required=info["auth_required"],
        has_embedded_certs=info["has_embedded_certs"],
        sha256=sha256,
        collected_at=utc_now_iso(),
        ovpn_config=clean_text,
        ovpn_base64=b64,
        stripped_directives=info["stripped_directives"],
        metadata=artifact.metadata,
    )
