"""IPSpeed HTML table adapter. Parses only publicly returned HTML and direct OVPN links.

This module does not solve or bypass Cloudflare, CAPTCHA, JavaScript challenges,
or any other access-control gate.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

_IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def _normalise_header(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", value.lower()).strip()


def _valid_ip(value: str) -> str | None:
    match = _IP_RE.search(value)
    if not match:
        return None
    try:
        return str(ipaddress.ip_address(match.group(0)))
    except ValueError:
        return None


def extract_ipspeed_entries(html: str, page_url: str) -> list[dict[str, Any]]:
    """Return unique {country, ip, url} rows from IPSpeed's HTML tables."""
    soup = BeautifulSoup(html, "lxml")
    page_host = (urlparse(page_url).hostname or "").lower()
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()

    for table in soup.find_all("table"):
        header_cells = table.find_all("th")
        headers = [_normalise_header(cell.get_text(" ", strip=True)) for cell in header_cells]
        country_idx = next(
            (i for i, h in enumerate(headers) if "country" in h or "location" in h),
            None,
        )
        ip_idx = next(
            (i for i, h in enumerate(headers) if h == "ip" or h.startswith("ip ") or "ip address" in h),
            None,
        )

        for row in table.find_all("tr"):
            cells = row.find_all(["td", "th"])
            if not cells:
                continue

            candidate_url = None
            for anchor in row.find_all("a", href=True):
                href = anchor["href"].strip()
                if href.lower().startswith(("javascript:", "mailto:", "data:")):
                    continue
                absolute = urljoin(page_url, href)
                parsed = urlparse(absolute)
                # Only fetch direct IPSpeed-hosted .ovpn files.
                if (parsed.hostname or "").lower() != page_host:
                    continue
                if parsed.path.lower().endswith(".ovpn"):
                    candidate_url = absolute
                    break
            if not candidate_url or candidate_url in seen:
                continue

            cell_texts = [cell.get_text(" ", strip=True) for cell in cells]
            country = cell_texts[country_idx] if country_idx is not None and country_idx < len(cell_texts) else None
            ip = _valid_ip(cell_texts[ip_idx]) if ip_idx is not None and ip_idx < len(cell_texts) else None

            if not ip:
                for value in cell_texts:
                    ip = _valid_ip(value)
                    if ip:
                        break
            if not country:
                for cell in cells:
                    image = cell.find("img")
                    if image:
                        country = image.get("alt") or image.get("title")
                        if country:
                            break

            seen.add(candidate_url)
            entries.append({
                "country": country.strip() if isinstance(country, str) and country.strip() else None,
                "ip": ip,
                "url": candidate_url,
            })

    return entries
