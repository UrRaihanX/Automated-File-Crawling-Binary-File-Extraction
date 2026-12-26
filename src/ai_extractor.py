"""100% Free AI Extraction & Metadata Enrichment Layer.

Supports multiple zero-cost LLM providers with automatic fallback to deterministic
parsing when no AI provider is configured:
  1. GitHub Models (free with GITHUB_TOKEN, including inside GitHub Actions)
  2. Google Gemini Free Tier (GEMINI_API_KEY)
  3. Groq Free Tier (GROQ_API_KEY)
  4. Ollama Local Free LLM (OLLAMA_BASE_URL)
  5. Deterministic fallback (none)
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import requests

JSON_BLOCK_RE = re.compile(r"\{[\s\S]*\}")


class FreeAIExtractor:
    """Unified client for free AI providers used for unstructured HTML/metadata extraction."""

    def __init__(
        self,
        provider: str = "auto",
        max_chars_per_prompt: int = 12000,
        timeout_seconds: int = 25,
    ) -> None:
        self.max_chars_per_prompt = max_chars_per_prompt
        self.timeout_seconds = timeout_seconds
        self.calls_made = 0
        self.provider = self._resolve_provider(provider)

    def _resolve_provider(self, requested: str) -> str:
        req = (requested or "auto").strip().lower()
        if req != "auto":
            return req

        # Check explicit free providers in order of convenience
        if os.environ.get("GEMINI_API_KEY"):
            return "gemini"
        if os.environ.get("GROQ_API_KEY"):
            return "groq"
        if os.environ.get("GITHUB_MODELS_TOKEN") or os.environ.get("GITHUB_TOKEN"):
            return "github_models"
        if os.environ.get("OLLAMA_BASE_URL"):
            return "ollama"
        return "none"

    @property
    def enabled(self) -> bool:
        return self.provider != "none"

    def discover_ovpn_links(self, html_or_text: str, base_url: str) -> List[Dict[str, str]]:
        """Use a free LLM to extract candidate .ovpn or archive download URLs from messy HTML."""
        if not self.enabled or not html_or_text:
            return []

        snippet = html_or_text[: self.max_chars_per_prompt]
        prompt = (
            "You are a precise web extraction assistant. From the HTML/text snippet below "
            f"(base URL: {base_url}), extract direct download URLs for OpenVPN (.ovpn) files "
            "or archives (.zip, .tar.gz, .gz) containing .ovpn profiles.\n"
            "Rules:\n"
            "- Only return real URLs present in the snippet.\n"
            "- Never invent URLs and never suggest bypassing CAPTCHAs or login walls.\n"
            "- Return ONLY valid JSON with shape: "
            '{"links": [{"url": "https://...", "country": "optional", "proto": "tcp|udp|unknown"}]}.\n\n'
            f"SNIPPET:\n{snippet}"
        )

        raw_reply = self._chat(prompt)
        if not raw_reply:
            return []

        parsed = self._parse_json_response(raw_reply)
        if not parsed or not isinstance(parsed.get("links"), list):
            return []

        results: List[Dict[str, str]] = []
        seen = set()
        for item in parsed["links"]:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url", "")).strip()
            if not url:
                continue
            full_url = urljoin(base_url, url)
            if not full_url.startswith(("http://", "https://")) or full_url in seen:
                continue
            seen.add(full_url)
            results.append(
                {
                    "url": full_url,
                    "country": str(item.get("country", "")).strip(),
                    "proto": str(item.get("proto", "")).strip().lower(),
                }
            )
        return results

    def infer_country_from_context(self, filename: str, comment_header: str) -> Dict[str, Optional[str]]:
        """Use a free LLM to infer ISO-2 country code and country name from ambiguous filename/comments."""
        if not self.enabled:
            return {"country": None, "country_code": None}

        prompt = (
            "Infer the country name and 2-letter ISO country code from this OpenVPN filename "
            "and header comments. If unknown, return null values.\n"
            'Return ONLY valid JSON: {"country": "Japan" or null, "country_code": "JP" or null}.\n'
            f"Filename: {filename}\n"
            f"Header:\n{comment_header[:1000]}"
        )
        raw_reply = self._chat(prompt)
        parsed = self._parse_json_response(raw_reply or "")
        if not parsed:
            return {"country": None, "country_code": None}
        cc = parsed.get("country_code")
        if isinstance(cc, str) and len(cc.strip()) == 2:
            cc = cc.strip().upper()
        else:
            cc = None
        country = parsed.get("country")
        country = str(country).strip() if isinstance(country, str) and country.strip() else None
        return {"country": country, "country_code": cc}

    def _chat(self, prompt: str) -> Optional[str]:
        try:
            if self.provider == "gemini":
                return self._call_gemini(prompt)
            if self.provider == "groq":
                return self._call_openai_compat(
                    url="https://api.groq.com/openai/v1/chat/completions",
                    api_key=os.environ.get("GROQ_API_KEY", ""),
                    model=os.environ.get("AI_MODEL", "llama-3.3-70b-versatile"),
                    prompt=prompt,
                )
            if self.provider == "github_models":
                token = os.environ.get("GITHUB_MODELS_TOKEN") or os.environ.get("GITHUB_TOKEN", "")
                return self._call_openai_compat(
                    url="https://models.inference.ai.azure.com/chat/completions",
                    api_key=token,
                    model=os.environ.get("AI_MODEL", "gpt-4o-mini"),
                    prompt=prompt,
                )
            if self.provider == "ollama":
                base = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
                return self._call_ollama(base, os.environ.get("AI_MODEL", "llama3.2"), prompt)
        except Exception:
            return None
        return None

    def _call_gemini(self, prompt: str) -> Optional[str]:
        api_key = os.environ.get("GEMINI_API_KEY", "")
        if not api_key:
            return None
        model = os.environ.get("AI_MODEL", "gemini-2.5-flash")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        resp = requests.post(
            url,
            params={"key": api_key},
            json={
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0.0, "responseMimeType": "application/json"},
            },
            timeout=self.timeout_seconds,
        )
        self.calls_made += 1
        if resp.status_code != 200:
            return None
        data = resp.json()
        candidates = data.get("candidates") or []
        if not candidates:
            return None
        parts = candidates[0].get("content", {}).get("parts", [])
        return "".join(p.get("text", "") for p in parts if isinstance(p, dict))

    def _call_openai_compat(self, url: str, api_key: str, model: str, prompt: str) -> Optional[str]:
        if not api_key:
            return None
        resp = requests.post(
            url,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": model,
                "temperature": 0.0,
                "messages": [
                    {"role": "system", "content": "Respond only with compact valid JSON."},
                    {"role": "user", "content": prompt},
                ],
            },
            timeout=self.timeout_seconds,
        )
        self.calls_made += 1
        if resp.status_code != 200:
            return None
        data = resp.json()
        choices = data.get("choices") or []
        if not choices:
            return None
        return choices[0].get("message", {}).get("content")

    def _call_ollama(self, base_url: str, model: str, prompt: str) -> Optional[str]:
        resp = requests.post(
            f"{base_url}/api/generate",
            json={
                "model": model,
                "prompt": prompt,
                "format": "json",
                "stream": False,
            },
            timeout=self.timeout_seconds,
        )
        self.calls_made += 1
        if resp.status_code != 200:
            return None
        return resp.json().get("response")

    @staticmethod
    def _parse_json_response(raw: str) -> Optional[Dict[str, Any]]:
        if not raw:
            return None
        match = JSON_BLOCK_RE.search(raw.strip())
        if not match:
            return None
        try:
            obj = json.loads(match.group(0))
            return obj if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            return None
