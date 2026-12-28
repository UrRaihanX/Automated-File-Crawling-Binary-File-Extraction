from __future__ import annotations

import json
from types import SimpleNamespace

from src.crawlers import crawl_publicvpnlist_api
from src.models import ExtractedArtifact


class FakeHttp:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def get(self, url, headers=None, check_robots=True):
        self.calls.append(url)
        if url not in self.responses:
            raise AssertionError(f"Unexpected HTTP request: {url}")
        return self.responses[url]


class FakeExtractor:
    def extract_bytes(self, data, filename, source_name, origin, metadata=None):
        text = data.decode("utf-8", errors="ignore")
        if "client" not in text or "remote " not in text:
            return []
        return [ExtractedArtifact(
            filename=filename,
            content=text,
            source_name=source_name,
            origin_url_or_path=origin,
            extraction_method="direct",
            metadata=metadata or {},
        )]


def response(url, status, body, content_type="text/plain"):
    return SimpleNamespace(
        url=url,
        status_code=status,
        content=body if isinstance(body, bytes) else body.encode(),
        headers={"content-type": content_type},
    )


def run_crawler(monkeypatch, payload, responses):
    monkeypatch.setenv("PUBLICVPNLIST_API_KEY", "test-api-key")
    api_url = (
        "https://publicvpnlist.com/api/v1/servers?protocol=openvpn&status=online"
        "&page=1&per_page=100&sort=last_checked&order=desc"
    )
    http = FakeHttp({
        api_url: response(api_url, 200, json.dumps(payload), "application/json"),
        **responses,
    })
    artifacts, report = crawl_publicvpnlist_api(
        {
            "name": "publicvpnlist",
            "type": "publicvpnlist_api",
            "api_base": "https://publicvpnlist.com/api/v1",
            "per_page": 100,
            "max_pages": 1,
            "max_direct_downloads": 10,
            "allowed_download_hosts": ["publicvpnlist.com"],
            "resolve_github_sources": False,
            "only_verified_matches": True,
        },
        http,
        FakeExtractor(),
        set(),
    )
    return artifacts, report, http


def test_server_page_is_not_mistaken_for_direct_download(monkeypatch):
    page_url = "https://publicvpnlist.com/server/example"
    payload = {
        "data": [{
            "id": "example",
            "ip": "vpn.example.net",
            "port": 1194,
            "transport": "udp",
            "server_page_url": page_url,
        }],
        "links": {"next": None},
    }

    page_body = json.dumps({"id": "example", "ip": "vpn.example.net"})
    artifacts, report, http = run_crawler(
        monkeypatch, payload, {page_url: response(page_url, 200, page_body, "application/json")}
    )

    assert artifacts == []
    assert http.calls == [
        "https://publicvpnlist.com/api/v1/servers?protocol=openvpn&status=online"
        "&page=1&per_page=100&sort=last_checked&order=desc",
        page_url,
    ]
    probe = report.details["server_page_live_probe"]
    assert probe["http_status"] == 200
    assert probe["payload_kind"] == "json_metadata"
    assert probe["valid_ovpn_profile"] is False
    flow = report.details["protected_download_flow"]
    assert flow["server_pages_available"] == 1
    assert flow["automated_page_requests"] == 1
    assert flow["automated_token_requests"] == 0
    assert flow["manual_download_required"] is True
    assert report.details["config_download"]["attempted"] == 0


def test_explicit_config_download_url_is_downloaded_and_validated(monkeypatch):
    download_url = "https://publicvpnlist.com/downloads/example.ovpn"
    profile = """client
dev tun
proto udp
remote vpn.example.net 1194
"""
    payload = {
        "data": [{
            "id": "example",
            "ip": "vpn.example.net",
            "port": 1194,
            "transport": "udp",
            "config_download_url": download_url,
        }],
        "links": {"next": None},
    }

    artifacts, report, http = run_crawler(
        monkeypatch,
        payload,
        {download_url: response(download_url, 200, profile, "application/x-openvpn-profile")},
    )

    assert len(artifacts) == 1
    assert artifacts[0].content == profile
    assert download_url in http.calls
    assert report.details["config_download"]["valid_profiles"] == 1


def test_manual_inbox_profile_is_ingested_without_api_key(monkeypatch, tmp_path):
    monkeypatch.delenv("PUBLICVPNLIST_API_KEY", raising=False)
    inbox = tmp_path / "publicvpnlist"
    inbox.mkdir()
    profile = inbox / "manual-server.ovpn"
    profile.write_text(
        "client\\ndev tun\\nproto udp\\nremote vpn.example.net 1194\\nnobind\\n",
        encoding="utf-8",
    )

    from src.extractor import BinaryFileExtractor

    artifacts, report = crawl_publicvpnlist_api(
        {
            "name": "publicvpnlist",
            "type": "publicvpnlist_api",
            "local_inbox_dir": str(inbox),
        },
        FakeHttp({}),
        BinaryFileExtractor(),
        set(),
    )

    assert len(artifacts) == 1
    assert artifacts[0].filename == "manual-server.ovpn"
    assert artifacts[0].content.startswith("client")
    assert report.status == "ok"
    assert report.downloaded_files == 1
