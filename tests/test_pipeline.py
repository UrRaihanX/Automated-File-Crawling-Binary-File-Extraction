"""Unit and integration tests for Automated File Crawling & Binary File Extraction."""

from __future__ import annotations

import base64
import gzip
import io
import json
import tarfile
import zipfile
from pathlib import Path

from src.ai_extractor import FreeAIExtractor
from src.bundler import deduplicate_records, write_single_file_bundle
from src.crawlers import _publicvpnlist_download_allowed, _publicvpnlist_download_url
from src.extractor import BinaryFileExtractor, detect_magic_type, extract_candidate_links
from src.models import ExtractedArtifact, SourceRunReport
from src.ovpn_validator import artifact_to_record, sanitize_and_parse_ovpn

SAMPLE_OVPN = """client
dev tun
proto tcp
remote 203.0.113.10 443
resolv-retry infinite
nobind
script-security 2
up /etc/openvpn/malicious.sh
<ca>
-----BEGIN CERTIFICATE-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
-----END CERTIFICATE-----
</ca>
"""

SAMPLE_OVPN_UDP = """client
dev tun
proto udp
remote 198.51.100.25 1194
nobind
"""


def test_validator_sanitizes_dangerous_directives():
    parsed = sanitize_and_parse_ovpn(SAMPLE_OVPN, strip_dangerous=True)
    assert parsed is not None
    clean_text, info = parsed
    assert "script-security" not in clean_text
    assert "malicious.sh" not in clean_text
    assert info["remote_host"] == "203.0.113.10"
    assert info["port"] == 443
    assert info["proto"] == "tcp"
    assert info["has_embedded_certs"] is True
    assert set(info["stripped_directives"]) == {"script-security", "up"}


def test_magic_byte_nested_zip_gzip_tar_extraction():
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        raw = SAMPLE_OVPN_UDP.encode("utf-8")
        ti = tarfile.TarInfo(name="../../evil_path/server.ovpn")
        ti.size = len(raw)
        tf.addfile(ti, io.BytesIO(raw))

    gz_bytes = gzip.compress(tar_buf.getvalue())

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("nested/blob.bin", gz_bytes)
        zf.writestr("direct/first.ovpn", SAMPLE_OVPN)

    payload = zip_buf.getvalue()
    assert detect_magic_type(payload, "unknown.dat") == "zip"

    extractor = BinaryFileExtractor()
    artifacts = extractor.extract_bytes(payload, "bundle.dat", "ipspeed", "local://bundle.dat")
    assert len(artifacts) == 2

    records = [artifact_to_record(a) for a in artifacts]
    records = [r for r in records if r is not None]
    remotes = {(r.remote_host, r.port, r.proto) for r in records}
    assert ("203.0.113.10", 443, "tcp") in remotes
    assert ("198.51.100.25", 1194, "udp") in remotes


def test_csv_base64_and_har_extraction():
    b64 = base64.b64encode(SAMPLE_OVPN.encode("utf-8")).decode("ascii")
    csv_data = f"*vpn_servers\n#HostName,IP,CountryLong,CountryShort,OpenVPN_ConfigData_Base64\nvpn1,203.0.113.10,Japan,JP,{b64}\n"

    extractor = BinaryFileExtractor()
    csv_arts = extractor.extract_bytes(csv_data.encode("utf-8"), "vpngate.csv", "vpngate_public", "https://example.test/csv")
    assert len(csv_arts) == 1
    assert csv_arts[0].metadata["country_code"] == "JP"

    har_payload = json.dumps(
        {
            "log": {
                "entries": [
                    {
                        "request": {"url": "https://ipspeed.info/ovpn/jp.ovpn"},
                        "response": {"content": {"text": b64, "encoding": "base64"}},
                    }
                ]
            }
        }
    ).encode("utf-8")
    har_arts = extractor.extract_bytes(har_payload, "capture.har", "ipspeed", "local://capture.har")
    assert len(har_arts) == 1
    assert har_arts[0].extraction_method == "har"


def test_html_link_discovery_and_inline_extraction():
    html = f"""<!doctype html>
    <html><body>
      <a href="/configs/us-443.ovpn">Download US</a>
      <a href="/packs/all.zip">Download Zip</a>
      <a href="javascript:void(0)">Ignore</a>
      <pre>{SAMPLE_OVPN_UDP}</pre>
    </body></html>
    """
    links = extract_candidate_links(html, "https://example.org/freevpn")
    assert "https://example.org/configs/us-443.ovpn" in links
    assert "https://example.org/packs/all.zip" in links

    extractor = BinaryFileExtractor()
    arts = extractor.extract_bytes(html.encode("utf-8"), "page.html", "ipspeed", "https://example.org/freevpn")
    assert len(arts) == 1
    assert arts[0].extraction_method == "inline"


def test_deduplication_and_single_file_bundler(tmp_path: Path):
    art1 = ExtractedArtifact("a.ovpn", SAMPLE_OVPN, "ipspeed", "url1", "direct", {"country_code": "JP"})
    art2 = ExtractedArtifact("b.ovpn", SAMPLE_OVPN, "publicvpnlist", "url2", "zip", {"country_code": "JP"})
    art3 = ExtractedArtifact("c.ovpn", SAMPLE_OVPN_UDP, "huntvpn", "local", "direct", {"country_code": "US"})

    records = [artifact_to_record(a) for a in (art1, art2, art3)]
    records = [r for r in records if r is not None]
    deduped, dupes = deduplicate_records(records)
    assert len(deduped) == 2
    assert dupes == 1

    out_json = tmp_path / "collected_ovpn.json"
    out_report = tmp_path / "crawl_report.json"
    out_txt = tmp_path / "collected_ovpn.bundle.txt"

    summary = write_single_file_bundle(
        records=records,
        reports=[SourceRunReport(source="ipspeed", source_type="web_ovpn", status="ok", message="ok", valid_profiles=1)],
        output_json_path=out_json,
        report_json_path=out_report,
        ai_provider_used="none",
        write_text_bundle=True,
        text_bundle_path=out_txt,
    )
    assert summary["total_profiles"] == 2
    assert summary["duplicates_removed"] == 1
    assert out_json.exists()
    assert out_report.exists()
    assert out_txt.exists()

    loaded = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(loaded["profiles"]) == 2
    assert "=== BEGIN OVPN" in out_txt.read_text(encoding="utf-8")


def test_free_ai_extractor_offline_fallback():
    ai = FreeAIExtractor(provider="none")
    assert ai.enabled is False
    assert ai.discover_ovpn_links("<a href='/a.ovpn'>a</a>", "https://example.com") == []
    assert ai.infer_country_from_context("jp_server.ovpn", "# Japan") == {"country": None, "country_code": None}


def test_publicvpnlist_download_url_requires_https_and_trusted_host():
    trusted = {"publicvpnlist.com", "www.publicvpnlist.com"}
    assert _publicvpnlist_download_allowed(
        "https://publicvpnlist.com/api/v1/configs/123/download", trusted
    )
    assert _publicvpnlist_download_allowed(
        "https://www.publicvpnlist.com/download/one-time-token", trusted
    )
    assert not _publicvpnlist_download_allowed(
        "http://publicvpnlist.com/config.ovpn", trusted
    )
    assert not _publicvpnlist_download_allowed(
        "https://evil.example/config.ovpn", trusted
    )
    assert not _publicvpnlist_download_allowed(
        "javascript:alert(1)", trusted
    )


def test_publicvpnlist_download_url_uses_only_explicit_config_url():
    direct = "https://publicvpnlist.com/download/config.ovpn"
    temporary = "https://publicvpnlist.com/download/temp-signed-token"
    assert _publicvpnlist_download_url({"config_download_url": direct}) == direct
    # temporary_ovpn_url is a browser-initiated protected flow, not a raw file URL.
    assert _publicvpnlist_download_url({"temporary_ovpn_url": temporary}) is None
    assert _publicvpnlist_download_url({"download_page_url": temporary}) is None
    assert _publicvpnlist_download_url({"temporary_ovpn_url": None}) is None
