import json

from src.extractor import BinaryFileExtractor
from src.ipspeed_adapter import crawl_ipspeed_github_mirror


class FakeResponse:
    def __init__(self, url, status_code, content):
        self.url = url
        self.status_code = status_code
        self.content = content
        self.headers = {"content-type": "application/json"}


class FakeHttp:
    def __init__(self):
        self.calls = []

    def get(self, url, check_robots=True):
        self.calls.append(url)
        if "api.github.com" in url:
            payload = {
                "tree": [
                    {"type": "blob", "path": "[IPSPEED]/Japan/test.ovpn"},
                    {"type": "blob", "path": "[IPSPEED]/Japan/readme.txt"},
                    {"type": "blob", "path": "[FOVPN] Japan/other.ovpn"},
                    {"type": "tree", "path": "[IPSPEED]/Japan/folder"},
                ]
            }
            return FakeResponse(url, 200, json.dumps(payload).encode())
        profile = b"client\ndev tun\nproto udp\nremote 203.0.113.10 1194\n"
        return FakeResponse(url, 200, profile)


def test_mirror_downloads_only_ipspeed_ovpn_files():
    http = FakeHttp()
    cfg = {
        "name": "ipspeed_github_mirror",
        "tree_api_url": "https://api.github.com/repos/gr33n37/ovpn/git/trees/main?recursive=1",
        "raw_base_url": "https://raw.githubusercontent.com/gr33n37/ovpn/main/",
        "path_prefix": "[IPSPEED]/",
        "max_downloads": 10,
        "download_interval_seconds": 1,
    }

    artifacts, report = crawl_ipspeed_github_mirror(cfg, http, BinaryFileExtractor())

    assert report.status == "ok"
    assert report.discovered_links == 1
    assert report.downloaded_files == 1
    assert len(artifacts) == 1
    assert artifacts[0].metadata["provider"] == "IPSpeed"
    assert artifacts[0].metadata["mirror_snapshot"] is True
    assert len(http.calls) == 2
    assert "%5BIPSPEED%5D" in http.calls[1]
