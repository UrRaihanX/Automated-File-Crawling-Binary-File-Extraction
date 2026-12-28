"""Tests for the dedicated four-stage IPSpeed adapter."""
from __future__ import annotations

from src.ipspeed import crawl_ipspeed, parse_ipspeed_table

SAMPLE = """client
dev tun
proto udp
remote 198.51.100.25 1194
nobind
"""


def test_parse_table_extracts_country_ip_and_direct_ovpn_url():
    html = """<table><tr><th>Country</th><th>IP Address</th><th>Config</th></tr>
    <tr><td>Japan</td><td>203.0.113.8</td>
    <td><a href="/configs/jp.ovpn">Download</a></td></tr></table>"""
    rows = parse_ipspeed_table(html, "https://ipspeed.info/free-openvpn.php")
    assert rows == [{
        "country": "Japan",
        "ip": "203.0.113.8",
        "url": "https://ipspeed.info/configs/jp.ovpn",
    }]


def test_parse_table_ignores_non_ovpn_and_duplicate_links():
    html = """<table><tr><td>US 203.0.113.9</td>
    <td><a href="/file.zip">zip</a><a href="/us.ovpn">one</a>
    <a href="/us.ovpn">duplicate</a></td></tr></table>"""
    rows = parse_ipspeed_table(html, "https://ipspeed.info/free-openvpn.php")
    assert len(rows) == 1
    assert rows[0]["url"] == "https://ipspeed.info/us.ovpn"


def test_crawl_runs_all_four_stages_and_validates(monkeypatch):
    import src.ipspeed as adapter

    class FakeResponse:
        def __init__(self, url, body):
            self.url = url
            self.status_code = 200
            self.content = body

    html = b"""<table><tr><th>Country</th><th>IP</th><th>Config</th></tr>
    <tr><td>Japan</td><td>198.51.100.25</td>
    <td><a href="/jp.ovpn">download</a></td></tr></table>"""

    class FakeHttp:
        def __init__(self):
            self.calls = []
        def get(self, url, check_robots=True):
            self.calls.append(url)
            if url.endswith("free-openvpn.php"):
                return FakeResponse(url, html)
            return FakeResponse(url, SAMPLE.encode())

    monkeypatch.setattr(adapter.time, "sleep", lambda _: None)
    http = FakeHttp()
    artifacts, report = crawl_ipspeed(
        {"name": "ipspeed", "page_url": "https://ipspeed.info/free-openvpn.php",
         "download_interval_seconds": 0}, http
    )
    assert len(http.calls) == 2
    assert len(artifacts) == 1
    assert artifacts[0].metadata["ipspeed_validated"] is True
    assert artifacts[0].metadata["country"] == "Japan"
    assert report.downloaded_files == 1
    assert report.extracted_candidates == 1
    assert "beautifulsoup_table_parse" in report.details["pipeline_stages"]


def test_crawl_rejects_non_openvpn_download():
    class FakeResponse:
        def __init__(self, url, body):
            self.url = url
            self.status_code = 200
            self.content = body
    html = b'<table><tr><td><a href="/bad.ovpn">download</a></td></tr></table>'
    class FakeHttp:
        def get(self, url, check_robots=True):
            return FakeResponse(url, html if url.endswith("php") else b"not an ovpn file")
    artifacts, report = crawl_ipspeed(
        {"name": "ipspeed", "page_url": "https://ipspeed.info/free-openvpn.php",
         "download_interval_seconds": 0}, FakeHttp()
    )
    assert artifacts == []
    assert report.details["invalid_downloads"] == ["https://ipspeed.info/bad.ovpn"]
