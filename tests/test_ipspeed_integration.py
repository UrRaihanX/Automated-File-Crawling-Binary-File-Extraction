# IPSpeed parser and browser diagnostics regression tests.
from src.ipspeed_adapter import extract_ipspeed_entries
from src.ipspeed_browser import classify_page


def test_extracts_only_same_host_https_ovpn_links():
    html = """
    <table>
      <tr><th>Country</th><th>IP</th><th>Config</th></tr>
      <tr><td>Germany</td><td>1.2.3.4</td>
          <td><a href="/files/de.ovpn">Download</a></td></tr>
      <tr><td>France</td><td>5.6.7.8</td>
          <td><a href="https://evil.example/config.ovpn">Download</a></td></tr>
      <tr><td>US</td><td>8.8.8.8</td>
          <td><a href="http://ipspeed.info/plain.ovpn">Download</a></td></tr>
    </table>
    """
    entries = extract_ipspeed_entries(html, "https://ipspeed.info/freevpn_openvpn.php")
    assert entries == [{
        "country": "Germany",
        "ip": "1.2.3.4",
        "url": "https://ipspeed.info/files/de.ovpn",
    }]


def test_deduplicates_links():
    html = """
    <table>
      <tr><th>Country</th><th>IP</th></tr>
      <tr><td>Germany</td><td>1.2.3.4</td><td><a href="/a.ovpn">A</a></td></tr>
      <tr><td>Germany</td><td>1.2.3.4</td><td><a href="/a.ovpn">A</a></td></tr>
    </table>
    """
    assert len(extract_ipspeed_entries(html, "https://ipspeed.info/list")) == 1


def test_browser_challenge_classification():
    assert classify_page("Just a moment...", "Checking your browser") == "challenge_required"
    assert classify_page("IPSpeed", "Public server list") == "page"

def test_extracts_ipspeed_server_page_link_when_filename_is_link_text():
    html = """
    <table>
      <tr><th>Location</th><th>File</th><th>Uptime</th></tr>
      <tr><td>Japan</td><td><a href="/server.php?id=123">219.100.37.176.ovpn</a></td><td>64 days</td></tr>
    </table>
    """
    assert extract_ipspeed_entries(html, "https://ipspeed.info/free-openvpn.php") == [{
        "country": "Japan",
        "ip": "219.100.37.176",
        "url": "https://ipspeed.info/server.php?id=123",
    }]
