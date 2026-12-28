# Automated File Crawling & Binary File Extraction (.ovpn)

A modular, compliant **Automated File Crawling & Binary File Extraction** pipeline that collects, extracts, sanitizes, deduplicates, and bundles OpenVPN (`.ovpn`) configurations into a **single unified file** (`output/collected_ovpn.json`), powered by **100% Free AI** (with deterministic fallback).

## Key Capabilities

- **Magic-Byte Binary & Archive Extraction (`src/extractor.py`)**
  - Detects file formats by binary magic signatures (`ZIP`, `TAR`, `GZIP`, `BZIP2`, `XZ`) rather than trusting extensions.
  - Safe recursive archive unpacking with Zip-Slip path traversal protection and decompression-bomb budgets.
  - Carves `.ovpn` configs from raw `.ovpn`/`.conf` files, nested archives, Base64 blobs, `data:` URIs, CSV feeds, JSON payloads, HTML `<pre>`/`<code>`/`<textarea>` blocks, and browser-exported `.har` snapshots.
- **100% Free AI Extraction Layer (`src/ai_extractor.py`)**
  - Auto-selects the best available free AI backend with zero paid APIs required:
    1. **Google Gemini Free Tier** (`GEMINI_API_KEY`, `gemini-2.5-flash`)
    2. **Groq Free Tier** (`GROQ_API_KEY`, `llama-3.3-70b-versatile`)
    3. **GitHub Models** (`GITHUB_TOKEN` — free inside GitHub Actions, `gpt-4o-mini`)
    4. **Ollama Local Free LLM** (`OLLAMA_BASE_URL`, `llama3.2` / `qwen2.5:3b`)
    5. **Deterministic Heuristic Fallback** (`none` — works offline with zero keys)
- **OpenVPN Validation & Security Sanitization (`src/ovpn_validator.py`)**
  - Validates `remote`, `port`, and `proto` directives.
  - Strips dangerous client-side code-execution directives (`script-security`, `up`, `down`, `route-up`, `plugin`, `tls-verify`, etc.).
- **Single-File Output (`src/bundler.py`)**
  - Deduplicates profiles across all sources by `(remote_host, port, proto)` and SHA-256 hash.
  - Writes everything into a single unified JSON file: **`output/collected_ovpn.json`** (containing both plain `ovpn_config` and `ovpn_base64`, plus full metadata and crawl telemetry).
  - Optional `--bundle-text` flag also writes a single delimited plain-text bundle (`output/collected_ovpn.bundle.txt`).

## Target Website Compliance & Status

This crawler strictly respects `robots.txt`, rate limits, and site access controls. It **never bypasses CAPTCHAs, Cloudflare challenges, or anti-bot gates**.

| Source | Access Method | Notes |
|---|---|---|
| **PublicVPNList** (`publicvpnlist.com`) | Official REST API v1 (`PUBLICVPNLIST_API_KEY`) + `inbox/publicvpnlist/` | PublicVPNList provides an official API (`/api/v1/servers?protocol=openvpn`). Obtain a free 24-hour or permanent API key at [publicvpnlist.com/api/protocols/openvpn/](https://publicvpnlist.com/api/protocols/openvpn/) and set `PUBLICVPNLIST_API_KEY`. |
| **IPSpeed** (`ipspeed.info`) | Dedicated four-stage adapter | Fetches `free-openvpn.php` with the shared Requests-based compliant HTTP client, parses Country/IP/direct `.ovpn` links from HTML tables using BeautifulSoup, downloads each direct config with an 11-second interval, then validates/sanitizes it as an OpenVPN profile. Robots.txt and anti-bot challenges are respected; no challenge bypass is attempted. |
| **HuntVPN** (`huntvpn.dev`) | Local snapshot ingestion (`inbox/huntvpn/`) | HuntVPN explicitly states on its homepage that automated scraping is prohibited and disallows `/api/` in `robots.txt`. Automated crawling is intentionally disabled; place any personally downloaded configs/archives in `inbox/huntvpn/` to bundle them. |
| **VPNGate Public** (`vpngate.net`) | Official public CSV API (Base64 `.ovpn`) | Open academic feed with Base64-encoded `.ovpn` configs — works out-of-the-box with no CAPTCHA or API key. |
| **Local Inbox** (`inbox/`) | Recursive binary/archive extraction | Drop any `.ovpn`, `.zip`, `.tar.gz`, `.gz`, `.bz2`, `.xz`, `.har`, `.html`, `.json`, or `.csv` files here. |

## IPSpeed Adapter Flow\n\n1. **HTTP fetch:** request the configured `page_url` (default: `https://ipspeed.info/free-openvpn.php`).\n2. **BeautifulSoup:** parse table rows and extract country, IP, and direct `.ovpn` URLs.\n3. **Downloader:** fetch each direct URL with `download_interval_seconds: 11`.\n4. **Validator:** reject non-OpenVPN payloads and sanitize accepted profiles before they enter the common bundler.\n\nThe live source may return an anti-bot challenge or change its HTML structure. In that case, the adapter reports the block/empty result instead of attempting to bypass the site's access controls.\n\n## Quick Start

```bash
pip install -r requirements.txt

# Run with deterministic parser (no API keys needed)
python main.py

# Run with optional Free AI + PublicVPNList API key + plain-text bundle
export PUBLICVPNLIST_API_KEY="your_key_here"
export GEMINI_API_KEY="your_free_gemini_key"   # or GROQ_API_KEY / GITHUB_TOKEN / OLLAMA_BASE_URL
python main.py --bundle-text
```

Output is written to:
- `output/collected_ovpn.json` — single unified file with all deduplicated `.ovpn` profiles + metadata
- `output/crawl_report.json` — transparent per-source status & telemetry report

## GitHub Actions Automation

`.github/workflows/crawl.yml` runs automatically every 6 hours (and on manual `workflow_dispatch`).
Add optional repository secrets under **Settings → Secrets and variables → Actions**:
- `PUBLICVPNLIST_API_KEY` (for official PublicVPNList API v1)
- `GEMINI_API_KEY` or `GROQ_API_KEY` (optional; `GITHUB_TOKEN` is already provided automatically for free GitHub Models)

## Running Tests

```bash
pytest -v
```