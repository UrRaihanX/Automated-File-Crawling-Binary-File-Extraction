"""Compliant HTTP client with robots.txt enforcement, rate limiting, and anti-bot challenge detection.

Never attempts to solve or bypass CAPTCHAs, Cloudflare Turnstile/JS challenges,
or access-control gates. Instead, detects them cleanly and raises structured errors.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict, Optional
from urllib.parse import urlparse
from urllib.robotparser import RobotFileParser

import requests


class AntiBotChallengeError(RuntimeError):
    """Raised when a remote origin presents a CAPTCHA or anti-bot challenge."""

    def __init__(self, url: str, reason: str, status_code: int = 403) -> None:
        super().__init__(f"Anti-bot challenge detected at {url} ({status_code}): {reason}")
        self.url = url
        self.reason = reason
        self.status_code = status_code


class RobotsDisallowedError(RuntimeError):
    """Raised when robots.txt disallows crawling the target URL."""

    def __init__(self, url: str) -> None:
        super().__init__(f"Disallowed by robots.txt: {url}")
        self.url = url


@dataclass
class FetchResult:
    url: str
    status_code: int
    headers: Dict[str, str]
    content: bytes


CHALLENGE_BODY_MARKERS = (
    "challenges.cloudflare.com",
    "cf-turnstile",
    "just a moment...",
    "checking your browser",
    "g-recaptcha",
    "hcaptcha",
    "verify you are human",
)


class CompliantHttpClient:
    """Polite HTTP client honoring robots.txt, rate limits, and size caps."""

    def __init__(
        self,
        user_agent: str,
        timeout_seconds: int = 20,
        max_retries: int = 2,
        rate_limit_delay_seconds: float = 1.0,
        respect_robots_txt: bool = True,
        max_download_bytes: int = 25 * 1024 * 1024,
    ) -> None:
        self.user_agent = user_agent
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.rate_limit_delay_seconds = rate_limit_delay_seconds
        self.respect_robots_txt = respect_robots_txt
        self.max_download_bytes = max_download_bytes

        self._session = requests.Session()
        self._session.headers.update({"User-Agent": user_agent})
        self._robots_cache: Dict[str, Optional[RobotFileParser]] = {}
        self._last_request_by_host: Dict[str, float] = {}

    def is_allowed_by_robots(self, url: str) -> bool:
        if not self.respect_robots_txt:
            return True
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin not in self._robots_cache:
            rp = RobotFileParser()
            robots_url = f"{origin}/robots.txt"
            try:
                resp = self._session.get(robots_url, timeout=min(10, self.timeout_seconds))
                if resp.status_code == 200 and "text/plain" in resp.headers.get("content-type", "text/plain").lower():
                    rp.parse(resp.text.splitlines())
                    self._robots_cache[origin] = rp
                else:
                    self._robots_cache[origin] = None
            except requests.RequestException:
                self._robots_cache[origin] = None

        cached = self._robots_cache.get(origin)
        if cached is None:
            return True
        return cached.can_fetch(self.user_agent, url)

    def get(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        check_robots: bool = True,
    ) -> FetchResult:
        if check_robots and not self.is_allowed_by_robots(url):
            raise RobotsDisallowedError(url)

        host = urlparse(url).netloc
        self._throttle(host)

        last_exc: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            try:
                with self._session.get(
                    url,
                    headers=headers,
                    timeout=self.timeout_seconds,
                    stream=True,
                ) as resp:
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}

                    # Respect Retry-After on 429
                    if resp.status_code == 429:
                        retry_after = min(int(resp_headers.get("retry-after", "5")), 15)
                        if attempt < self.max_retries:
                            time.sleep(retry_after)
                            continue
                        raise AntiBotChallengeError(url, "HTTP 429 rate limited", 429)

                    # Detect Cloudflare / anti-bot challenge headers immediately
                    if resp_headers.get("cf-mitigated", "").lower() == "challenge":
                        raise AntiBotChallengeError(url, "Cloudflare cf-mitigated challenge", resp.status_code)

                    chunks = []
                    total = 0
                    for chunk in resp.iter_content(chunk_size=65536):
                        if not chunk:
                            continue
                        total += len(chunk)
                        if total > self.max_download_bytes:
                            raise ValueError(f"Response exceeded max_download_bytes ({self.max_download_bytes})")
                        chunks.append(chunk)
                    body = b"".join(chunks)

                    if resp.status_code in (403, 503):
                        sample = body[:8192].decode("utf-8", errors="ignore").lower()
                        for marker in CHALLENGE_BODY_MARKERS:
                            if marker in sample:
                                raise AntiBotChallengeError(url, f"Challenge marker '{marker}' detected", resp.status_code)

                    return FetchResult(
                        url=resp.url,
                        status_code=resp.status_code,
                        headers=resp_headers,
                        content=body,
                    )
            except (AntiBotChallengeError, RobotsDisallowedError, ValueError):
                raise
            except requests.RequestException as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    time.sleep(1.5 * (attempt + 1))

        raise RuntimeError(f"Failed to fetch {url}: {last_exc}")

    def _throttle(self, host: str) -> None:
        now = time.monotonic()
        prev = self._last_request_by_host.get(host)
        if prev is not None:
            elapsed = now - prev
            if elapsed < self.rate_limit_delay_seconds:
                time.sleep(self.rate_limit_delay_seconds - elapsed)
        self._last_request_by_host[host] = time.monotonic()
