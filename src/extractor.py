"""Binary & Archive File Extraction Engine with magic-byte detection and safety limits.

Supports recursive unpacking of ZIP, TAR/TAR.GZ/TAR.BZ2/TAR.XZ, GZIP, BZIP2, XZ,
as well as carving OpenVPN configs from HAR files, JSON/CSV datasets, HTML pages,
data URIs, and embedded Base64 blobs.
"""

from __future__ import annotations

import base64
import bz2
import csv
import gzip
import io
import json
import lzma
import os
import re
import tarfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from .models import ExtractedArtifact
from .ovpn_validator import looks_like_ovpn

# Magic byte signatures
MAGIC_ZIP = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
MAGIC_GZIP = b"\x1f\x8b"
MAGIC_BZIP2 = b"BZh"
MAGIC_XZ = b"\xfd7zXZ\x00"

# Base64 candidate regex (at least 160 chars -> >=120 decoded bytes, typical for .ovpn)
BASE64_BLOB_RE = re.compile(r"(?:[A-Za-z0-9+/]{40,}\s*){4,}={0,2}")
DATA_URI_RE = re.compile(
    r"data:[^;,\s\"']*?(?:openvpn|octet-stream|text/plain)[^;,\s\"']*;base64,([A-Za-z0-9+/=\s]+)",
    re.IGNORECASE,
)

# File extensions commonly linking to configs or archives
DOWNLOAD_EXT_RE = re.compile(
    r"\.(?:ovpn|conf|zip|tar\.gz|tgz|tar\.bz2|tar\.xz|gz|bz2|xz)(?:\?|$|#)",
    re.IGNORECASE,
)


def detect_magic_type(data: bytes, filename: str = "") -> str:
    """Detect binary container or text format using magic bytes first, extension second."""
    if not data:
        return "empty"
    if data.startswith(MAGIC_ZIP):
        return "zip"
    if data.startswith(MAGIC_GZIP):
        return "gzip"
    if data.startswith(MAGIC_BZIP2):
        return "bzip2"
    if data.startswith(MAGIC_XZ):
        return "xz"
    # TAR magic ("ustar" at offset 257)
    if len(data) > 265 and data[257:262] == b"ustar":
        return "tar"

    lower_name = filename.lower()
    if lower_name.endswith(".har"):
        return "har"
    if lower_name.endswith(".json"):
        return "json"
    if lower_name.endswith(".csv"):
        return "csv"
    if lower_name.endswith((".html", ".htm", ".xhtml")):
        return "html"

    # Inspect leading bytes for JSON / HTML / text
    sample = data[:4096].lstrip()
    if sample.startswith(b"{") or sample.startswith(b"["):
        if b'"log"' in sample and b'"entries"' in data[:16384]:
            return "har"
        return "json"
    if sample[:256].lower().startswith((b"<!doctype html", b"<html")):
        return "html"

    return "text"


def _safe_member_name(name: str) -> str:
    """Prevent Zip-Slip path traversal by flattening to a safe relative label."""
    cleaned = name.replace("\\", "/").lstrip("/")
    parts = [p for p in cleaned.split("/") if p not in ("", ".", "..")]
    return "/".join(parts) or "unnamed"


class ExtractionBudget:
    """Tracks decompression safety limits to prevent zip bombs."""

    def __init__(
        self,
        max_depth: int = 4,
        max_files: int = 5000,
        max_total_bytes: int = 100 * 1024 * 1024,
    ) -> None:
        self.max_depth = max_depth
        self.max_files = max_files
        self.max_total_bytes = max_total_bytes
        self.files_seen = 0
        self.bytes_seen = 0

    def consume(self, size: int) -> bool:
        self.files_seen += 1
        self.bytes_seen += max(0, size)
        return self.files_seen <= self.max_files and self.bytes_seen <= self.max_total_bytes


class BinaryFileExtractor:
    """Recursive binary, archive, and structured-text extractor for .ovpn profiles."""

    def __init__(
        self,
        max_depth: int = 4,
        max_files: int = 5000,
        max_total_bytes: int = 100 * 1024 * 1024,
    ) -> None:
        self.max_depth = max_depth
        self.max_files = max_files
        self.max_total_bytes = max_total_bytes

    def extract_bytes(
        self,
        data: bytes,
        filename: str,
        source_name: str,
        origin: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> List[ExtractedArtifact]:
        budget = ExtractionBudget(
            max_depth=self.max_depth,
            max_files=self.max_files,
            max_total_bytes=self.max_total_bytes,
        )
        artifacts: List[ExtractedArtifact] = []
        self._extract_recursive(
            data=data,
            filename=filename,
            source_name=source_name,
            origin=origin,
            metadata=metadata or {},
            depth=0,
            method="direct",
            budget=budget,
            out=artifacts,
        )
        return artifacts

    def extract_file(
        self,
        path: Path,
        source_name: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> List[ExtractedArtifact]:
        data = path.read_bytes()
        return self.extract_bytes(
            data=data,
            filename=path.name,
            source_name=source_name,
            origin=str(path),
            metadata=metadata,
        )

    def _extract_recursive(
        self,
        data: bytes,
        filename: str,
        source_name: str,
        origin: str,
        metadata: Dict[str, Any],
        depth: int,
        method: str,
        budget: ExtractionBudget,
        out: List[ExtractedArtifact],
    ) -> None:
        if depth > budget.max_depth or not budget.consume(len(data)):
            return

        ftype = detect_magic_type(data, filename)

        if ftype == "zip":
            self._unpack_zip(data, filename, source_name, origin, metadata, depth, budget, out)
            return

        if ftype == "tar":
            self._unpack_tar(data, filename, source_name, origin, metadata, depth, budget, out)
            return

        if ftype == "gzip":
            try:
                decompressed = gzip.decompress(data)
            except OSError:
                return
            inner_name = filename[:-3] if filename.lower().endswith(".gz") else f"{filename}.gunzip"
            self._extract_recursive(
                decompressed, inner_name, source_name, origin, metadata, depth + 1, "gzip", budget, out
            )
            return

        if ftype == "bzip2":
            try:
                decompressed = bz2.decompress(data)
            except OSError:
                return
            inner_name = filename[:-4] if filename.lower().endswith(".bz2") else f"{filename}.bunzip2"
            self._extract_recursive(
                decompressed, inner_name, source_name, origin, metadata, depth + 1, "bzip2", budget, out
            )
            return

        if ftype == "xz":
            try:
                decompressed = lzma.decompress(data)
            except lzma.LZMAError:
                return
            inner_name = filename[:-3] if filename.lower().endswith(".xz") else f"{filename}.unxz"
            self._extract_recursive(
                decompressed, inner_name, source_name, origin, metadata, depth + 1, "xz", budget, out
            )
            return

        # Decode text-based payloads safely
        text = self._decode_text(data)
        if not text:
            return

        if ftype == "har":
            self._extract_from_har(text, filename, source_name, origin, metadata, depth, budget, out)
            return

        if ftype == "json":
            self._extract_from_json(text, filename, source_name, origin, metadata, out)
            return

        if ftype == "csv":
            self._extract_from_csv(text, filename, source_name, origin, metadata, out)
            return

        if ftype == "html":
            self._extract_from_html(text, filename, source_name, origin, metadata, out)
            return

        # Direct OpenVPN profile
        if looks_like_ovpn(text):
            out.append(
                ExtractedArtifact(
                    filename=filename,
                    content=text,
                    source_name=source_name,
                    origin_url_or_path=origin,
                    extraction_method=method,
                    metadata=dict(metadata),
                )
            )
            return

        # Fallback: carve embedded base64 .ovpn blobs from arbitrary text
        self._carve_base64_ovpn(text, filename, source_name, origin, metadata, out)

    def _unpack_zip(
        self,
        data: bytes,
        filename: str,
        source_name: str,
        origin: str,
        metadata: Dict[str, Any],
        depth: int,
        budget: ExtractionBudget,
        out: List[ExtractedArtifact],
    ) -> None:
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    if info.file_size > budget.max_total_bytes:
                        continue
                    safe_name = _safe_member_name(info.filename)
                    try:
                        member_bytes = zf.read(info)
                    except (zipfile.BadZipFile, RuntimeError, OSError):
                        continue
                    self._extract_recursive(
                        member_bytes,
                        f"{filename}!{safe_name}",
                        source_name,
                        origin,
                        metadata,
                        depth + 1,
                        "zip",
                        budget,
                        out,
                    )
        except zipfile.BadZipFile:
            return

    def _unpack_tar(
        self,
        data: bytes,
        filename: str,
        source_name: str,
        origin: str,
        metadata: Dict[str, Any],
        depth: int,
        budget: ExtractionBudget,
        out: List[ExtractedArtifact],
    ) -> None:
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile() or member.size > budget.max_total_bytes:
                        continue
                    safe_name = _safe_member_name(member.name)
                    fh = tf.extractfile(member)
                    if fh is None:
                        continue
                    member_bytes = fh.read()
                    self._extract_recursive(
                        member_bytes,
                        f"{filename}!{safe_name}",
                        source_name,
                        origin,
                        metadata,
                        depth + 1,
                        "tar",
                        budget,
                        out,
                    )
        except tarfile.TarError:
            return

    def _extract_from_har(
        self,
        text: str,
        filename: str,
        source_name: str,
        origin: str,
        metadata: Dict[str, Any],
        depth: int,
        budget: ExtractionBudget,
        out: List[ExtractedArtifact],
    ) -> None:
        try:
            har = json.loads(text)
        except json.JSONDecodeError:
            return
        entries = har.get("log", {}).get("entries", [])
        if not isinstance(entries, list):
            return
        for idx, entry in enumerate(entries):
            req_url = entry.get("request", {}).get("url", f"entry_{idx}")
            content = entry.get("response", {}).get("content", {})
            body = content.get("text")
            if not isinstance(body, str) or not body:
                continue
            encoding = content.get("encoding", "")
            if encoding == "base64":
                try:
                    raw = base64.b64decode(body, validate=False)
                except Exception:
                    continue
            else:
                raw = body.encode("utf-8", errors="ignore")
            entry_meta = dict(metadata)
            entry_meta["har_url"] = req_url
            self._extract_recursive(
                raw,
                f"{filename}#entry_{idx}",
                source_name,
                req_url,
                entry_meta,
                depth + 1,
                "har",
                budget,
                out,
            )

    def _extract_from_json(
        self,
        text: str,
        filename: str,
        source_name: str,
        origin: str,
        metadata: Dict[str, Any],
        out: List[ExtractedArtifact],
    ) -> None:
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            self._carve_base64_ovpn(text, filename, source_name, origin, metadata, out)
            return

        def walk(node: Any, path: str, ctx_meta: Dict[str, Any]) -> None:
            if isinstance(node, dict):
                local_meta = dict(ctx_meta)
                for key in ("country", "country_name", "country_code", "hostname", "ip", "score", "speed_mbps", "latency_ms"):
                    if key in node and node[key] is not None:
                        local_meta[key] = node[key]
                for k, v in node.items():
                    walk(v, f"{path}.{k}" if path else str(k), local_meta)
            elif isinstance(node, list):
                for i, item in enumerate(node):
                    walk(item, f"{path}[{i}]", ctx_meta)
            elif isinstance(node, str) and len(node) >= 32:
                if looks_like_ovpn(node):
                    out.append(
                        ExtractedArtifact(
                            filename=f"{filename}:{path}",
                            content=node,
                            source_name=source_name,
                            origin_url_or_path=origin,
                            extraction_method="json",
                            metadata=dict(ctx_meta),
                        )
                    )
                else:
                    decoded = _try_decode_base64_ovpn(node)
                    if decoded:
                        out.append(
                            ExtractedArtifact(
                                filename=f"{filename}:{path}",
                                content=decoded,
                                source_name=source_name,
                                origin_url_or_path=origin,
                                extraction_method="base64",
                                metadata=dict(ctx_meta),
                            )
                        )

        walk(obj, "", metadata)

    def _extract_from_csv(
        self,
        text: str,
        filename: str,
        source_name: str,
        origin: str,
        metadata: Dict[str, Any],
        out: List[ExtractedArtifact],
    ) -> None:
        # Filter comment/banner lines (like VPNGate's "*vpn_servers")
        lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("*")]
        if not lines:
            return
        if lines[0].startswith("#"):
            lines[0] = lines[0].lstrip("#")
        reader = csv.DictReader(io.StringIO("\n".join(lines)))
        for idx, row in enumerate(reader):
            row_meta = dict(metadata)
            for k, v in row.items():
                if not k or v is None:
                    continue
                lk = k.lower()
                if lk in ("countrylong", "country", "country_name"):
                    row_meta["country"] = v.strip()
                elif lk in ("countryshort", "country_code"):
                    row_meta["country_code"] = v.strip()
                elif lk in ("speed", "ping", "score", "ip", "hostname"):
                    row_meta[lk] = v.strip()

            for col_name, val in row.items():
                if not isinstance(val, str) or len(val) < 40:
                    continue
                if looks_like_ovpn(val):
                    out.append(
                        ExtractedArtifact(
                            filename=f"{filename}#row_{idx}.ovpn",
                            content=val,
                            source_name=source_name,
                            origin_url_or_path=origin,
                            extraction_method="csv",
                            metadata=row_meta,
                        )
                    )
                    break
                decoded = _try_decode_base64_ovpn(val)
                if decoded:
                    out.append(
                        ExtractedArtifact(
                            filename=f"{filename}#row_{idx}.ovpn",
                            content=decoded,
                            source_name=source_name,
                            origin_url_or_path=origin,
                            extraction_method="base64",
                            metadata=row_meta,
                        )
                    )
                    break

    def _extract_from_html(
        self,
        html: str,
        filename: str,
        source_name: str,
        origin: str,
        metadata: Dict[str, Any],
        out: List[ExtractedArtifact],
    ) -> None:
        soup = BeautifulSoup(html, "lxml")

        # 1. Inline <pre>, <code>, <textarea> blocks
        for idx, tag in enumerate(soup.find_all(["pre", "code", "textarea"])):
            txt = tag.get_text("\n", strip=False)
            if looks_like_ovpn(txt):
                out.append(
                    ExtractedArtifact(
                        filename=f"{filename}#inline_{idx}.ovpn",
                        content=txt,
                        source_name=source_name,
                        origin_url_or_path=origin,
                        extraction_method="inline",
                        metadata=dict(metadata),
                    )
                )

        # 2. Data URIs containing base64 .ovpn
        for idx, match in enumerate(DATA_URI_RE.finditer(html)):
            decoded = _try_decode_base64_ovpn(match.group(1))
            if decoded:
                out.append(
                    ExtractedArtifact(
                        filename=f"{filename}#datauri_{idx}.ovpn",
                        content=decoded,
                        source_name=source_name,
                        origin_url_or_path=origin,
                        extraction_method="base64",
                        metadata=dict(metadata),
                    )
                )

    def _carve_base64_ovpn(
        self,
        text: str,
        filename: str,
        source_name: str,
        origin: str,
        metadata: Dict[str, Any],
        out: List[ExtractedArtifact],
    ) -> None:
        for idx, match in enumerate(BASE64_BLOB_RE.finditer(text)):
            decoded = _try_decode_base64_ovpn(match.group(0))
            if decoded:
                out.append(
                    ExtractedArtifact(
                        filename=f"{filename}#b64_{idx}.ovpn",
                        content=decoded,
                        source_name=source_name,
                        origin_url_or_path=origin,
                        extraction_method="base64",
                        metadata=dict(metadata),
                    )
                )

    @staticmethod
    def _decode_text(data: bytes) -> Optional[str]:
        for enc in ("utf-8", "utf-8-sig", "latin-1"):
            try:
                return data.decode(enc)
            except UnicodeDecodeError:
                continue
        return None


def _try_decode_base64_ovpn(raw: str) -> Optional[str]:
    compact = re.sub(r"\s+", "", raw)
    if len(compact) < 80:
        return None
    # Pad if necessary
    pad = len(compact) % 4
    if pad:
        compact += "=" * (4 - pad)
    try:
        decoded_bytes = base64.b64decode(compact, validate=True)
    except Exception:
        return None
    try:
        text = decoded_bytes.decode("utf-8", errors="ignore")
    except Exception:
        return None
    return text if looks_like_ovpn(text) else None


def extract_candidate_links(html: str, base_url: str) -> List[str]:
    """Extract direct .ovpn and archive download links from an HTML document."""
    soup = BeautifulSoup(html, "lxml")
    seen = set()
    links: List[str] = []

    for tag in soup.find_all(["a", "link", "area"]):
        href = tag.get("href")
        if not href or href.startswith(("javascript:", "mailto:", "#", "data:")):
            continue
        full_url = urljoin(base_url, href.strip())
        if DOWNLOAD_EXT_RE.search(full_url) or "ovpn" in full_url.lower():
            if full_url not in seen:
                seen.add(full_url)
                links.append(full_url)

    return links
