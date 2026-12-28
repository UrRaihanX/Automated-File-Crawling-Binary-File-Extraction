from src.ipspeed import extract_ipspeed_entries


def test_extracts_country_ip_and_direct_ovpn_link():
    html = """
    <table>
      <tr><th>Country</th><th>IP Address</th><th>Config</th></tr>
      <tr><td>Germany</td><td>45.152.19.10</td>
          <td><a href="/ovpn/45.152.19.10.ovpn">Download</a></td></tr>
    </table>
    """
    result = extract_ipspeed_entries(html, "https://ipspeed.info/freevpn_openvpn.php")
    assert result == [{
        "country": "Germany",
        "ip": "45.152.19.10",
        "url": "https://ipspeed.info/ovpn/45.152.19.10.ovpn",
    }]


def test_ignores_external_links_and_non_ovpn_files():
    html = """
    <table><tr><th>Country</th><th>IP</th><th>File</th></tr>
      <tr><td>Germany</td><td>45.152.19.10</td>
          <td><a href="https://other.example/config.ovpn">external</a></td></tr>
      <tr><td>France</td><td>45.152.19.11</td>
          <td><a href="/download.zip">archive</a></td></tr>
    </table>
    """
    assert extract_ipspeed_entries(html, "https://ipspeed.info/freevpn_openvpn.php") == []


def test_deduplicates_repeated_links():
    html = """
    <table><tr><th>Country</th><th>IP</th><th>File</th></tr>
      <tr><td>Germany</td><td>45.152.19.10</td><td><a href="/ovpn/a.ovpn">one</a></td></tr>
      <tr><td>Germany</td><td>45.152.19.10</td><td><a href="/ovpn/a.ovpn">two</a></td></tr>
    </table>
    """
    assert len(extract_ipspeed_entries(html, "https://ipspeed.info/freevpn_openvpn.php")) == 1
