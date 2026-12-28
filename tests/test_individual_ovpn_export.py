import json
import hashlib
from pathlib import Path

from src.bundler import write_single_file_bundle
from src.models import OvpnRecord


def _record(config: str) -> OvpnRecord:
    digest = hashlib.sha256(config.encode("utf-8")).hexdigest()
    return OvpnRecord(
        id=f"ipspeed_203.0.113.10_1194_udp_{digest[:8]}",
        source="ipspeed",
        origin="https://ipspeed.info/freevpn_openvpn.php",
        filename="sample.ovpn",
        extraction_method="direct",
        remote_host="203.0.113.10",
        port=1194,
        proto="udp",
        country="Example",
        country_code="EX",
        auth_required=False,
        has_embedded_certs=False,
        sha256=digest,
        collected_at="2026-12-28T00:00:00Z",
        ovpn_config=config,
        ovpn_base64="",
        metadata={},
    )


def test_individual_ovpn_export_is_written_next_to_json_bundle(tmp_path: Path):
    config = "client\ndev tun\nproto udp\nremote 203.0.113.10 1194\n"
    record = _record(config)
    json_path = tmp_path / "output" / "collected_ovpn.json"

    summary = write_single_file_bundle(
        records=[record],
        reports=[],
        output_json_path=json_path,
        report_json_path=tmp_path / "output" / "crawl_report.json",
        ai_provider_used="none",
    )

    expected = tmp_path / "output" / "ovpn_files" / f"{record.sha256[:16]}.ovpn"
    assert expected.exists()
    assert expected.read_text(encoding="utf-8") == config
    assert summary["individual_profiles_written"] == 1

    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["profile_files"][0]["sha256"] == record.sha256
    assert payload["meta"]["individual_profiles_enabled"] is True


def test_individual_ovpn_export_can_be_disabled(tmp_path: Path):
    config = "client\ndev tun\nproto udp\nremote 203.0.113.10 1194\n"
    record = _record(config)

    summary = write_single_file_bundle(
        records=[record],
        reports=[],
        output_json_path=tmp_path / "output" / "collected_ovpn.json",
        report_json_path=tmp_path / "output" / "crawl_report.json",
        ai_provider_used="none",
        write_individual_profiles=False,
    )

    assert summary["individual_profiles_written"] == 0
    assert not (tmp_path / "output" / "ovpn_files").exists()
