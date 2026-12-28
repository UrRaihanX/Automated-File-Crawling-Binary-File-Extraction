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
  - Writes the unified JSON file: **`output/collected_ovpn.json`** (plain `ovpn_config`, Base64, metadata, and crawl telemetry).
  - Also writes one SHA-256-named `.ovpn` file per deduplicated profile into **`output/ovpn_files/`** by default. Set `output.write_individual_profiles: false` to disable.
  - Optional `--bundle-text` flag writes a delimited plain-text bundle (`output/collected_ovpn.bundle.txt`).

## Target Website Compliance & Status

This crawler strictly respects `robots.txt`, rate limits, and site access controls. It **never bypasses CAPTCHAs, Cloudflare challenges, or anti-bot gates**.

| Source | Access Method | Notes |
|---|---|---|
| **PublicVPNList** (`publicvpnlist.com`) | Official REST API v1 (`PUBLICVPNLIST_API_KEY`) + `inbox/publicvpnlist/` | PublicVPNList provides an official API (`/api/v1/servers?protocol=openvpn`). Obtain a free 24-hour or permanent API key at [publicvpnlist.com/api/protocols/openvpn/](https://publicvpnlist.com/api/protocols/openvpn/) and set `PUBLICVPNLIST_API_KEY`. |
| **IPSpeed** (`ipspeed.info`) | Dedicated HTML-table adapter + optional local browser inspection | Accepts only direct HTTPS `.ovpn` links hosted on IPSpeed itself, applies an 11-second minimum download gap, validates through the shared extractor/validator, and stops on 403/Cloudflare challenges. Browser-saved `.ovpn`, `.zip`, `.html`, or `.har` files in `inbox/ipspeed/` are still ingested. |\n| **IPSpeed GitHub mirror** (`gr33n37/ovpn`) | Git tree API + raw file downloads | Downloads only `[IPSPEED]/` snapshot files. These are third-party mirror copies, not live IPSpeed downloads, and may be stale. |
| **HuntVPN** (`huntvpn.dev`) | Local snapshot ingestion (`inbox/huntvpn/`) | HuntVPN explicitly states on its homepage that automated scraping is prohibited and disallows `/api/` in `robots.txt`. Automated crawling is intentionally disabled; place any personally downloaded configs/archives in `inbox/huntvpn/` to bundle them. |
| **VPNGate Public** (`vpngate.net`) | Official public CSV API (Base64 `.ovpn`) | Open academic feed with Base64-encoded `.ovpn` configs — works out-of-the-box with no CAPTCHA or API key. |
| **Local Inbox** (`inbox/`) | Recursive binary/archive extraction | Drop any `.ovpn`, `.zip`, `.tar.gz`, `.gz`, `.bz2`, `.xz`, `.har`, `.html`, `.json`, or `.csv` files here. |

## Quick Start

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
- `output/ovpn_files/*.ovpn` — separate sanitized profile files, named by SHA-256

## GitHub Actions Automation

`.github/workflows/crawl.yml` runs automatically every 6 hours (and on manual `workflow_dispatch`).
Add optional repository secrets under **Settings → Secrets and variables → Actions**:
- `PUBLICVPNLIST_API_KEY` (for official PublicVPNList API v1)
- `GEMINI_API_KEY` or `GROQ_API_KEY` (optional; `GITHUB_TOKEN` is already provided automatically for free GitHub Models)

## Running Tests

```bash
pytest -v
```

## IPSpeed adapter

The IPSpeed source uses its own adapter (`src/ipspeed_adapter.py`) while reusing the
shared `CompliantHttpClient`, binary extractor, validator, deduplication, and reporting
pipeline. It only follows direct HTTPS `.ovpn` links on the configured IPSpeed host.
The download interval is clamped to at least 11 seconds. A 403, 429, Cloudflare
challenge, or robots.txt denial stops the affected remote operation; no UC/stealth
mode, CAPTCHA solver, fingerprint spoofing, proxy rotation, or challenge bypass is used.

Run only IPSpeed:

```bash
python main.py --sources ipspeed --ai-provider none
```

### Optional local browser inspection

SeleniumBase is optional and is not installed in GitHub Actions crawler jobs. It opens
a normal visible Chrome browser for manual inspection and saves the page HTML only if
the page is not showing a challenge. It does not auto-solve or bypass challenges.

```bash
pip install -r requirements-browser.txt
python scripts/inspect_ipspeed.py --wait-for-user
```

To inspect without a visible window:

```bash
python scripts/inspect_ipspeed.py --headless
```

If the site continues to show a challenge, the script reports
`challenge_required` and does not save the challenge page as crawl input.

### Live download smoke test

GitHub Actions → **IPSpeed Adapter Tests** → **Run workflow**. Set
`run_live=true` to test the live listing and at most the first direct configuration
download. The workflow uploads `ipspeed-live-smoke-report.json` as an artifact.
A challenge or robots.txt denial is reported as a blocked test, not bypassed.
