from __future__ import annotations

import json
from pathlib import Path

from src.crawlers import crawl_publicvpnlist_api
from src.models import ExtractedArtifact


class FakeHttp:
    def __init__(self, responses):
        self.responses = responses

    def get(self, url, headers=None, check_robots=True):
        response = self.responses[url]
        return response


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
    from types import SimpleNamespace
    return SimpleNamespace(
        url=url,
        status_code=status,
        content=body if isinstance(body, bytes) else body.encode(),
        headers={"content-type": content_type},
    )


def test_server_page_fallback_downloads_valid_ovpn(monkeypatch):
    monkeypatch.setenv("PUBLICVPNLIST_API_KEY", "test-api-key")
    api_url = (
        "https://publicvpnlist.com/api/v1/servers?protocol=openvpn&status=online"
        "&page=1&per_page=100&sort=last_checked&order=desc"
    )
    page_url = "https://publicvpnlist.com/server/example"
    download_url = "https://publicvpnlist.com/downloads/example.ovpn"
    profile = "client\ndev tun\nproto udp\nremote vpn.example.net 1194\n"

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
    html = '<html><a href="/downloads/example.ovpn">Download OpenVPN configuration</a></html>'
    http = FakeHttp({
        api_url: response(api_url, 200, json.dumps(payload), "application/json"),
        page_url: response(page_url, 200, html, "text/html"),
        download_url: response(download_url, 200, profile, "application/x-openvpn-profile"),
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

    assert len(artifacts) == 1
    assert artifacts[0].content == profile
    assert report.details["server_page_fallback"]["candidate_links"] == 1
    assert report.details["config_download"]["valid_profiles"] == 1
