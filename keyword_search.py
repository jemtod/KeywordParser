"""Search providers, URL parsing, request throttling, and bounded DNS lookups."""

from __future__ import annotations

import base64
import binascii
import html
import ipaddress
import json
import math
import re
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import Callable
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse
from urllib.request import Request, urlopen

DEFAULT_TIMEOUT = 15
DEFAULT_MAX_RESULTS = 100
DEFAULT_EXTRA_PAGES = 10
DEFAULT_DELAY = 0.2
MAX_THREADS = 10
REQUEST_RETRIES = 3
RETRY_BACKOFF = 1.0
USER_AGENT = "KeywordDomainScanner/2.0 (public research)"

SEARCH_REGIONS = {
    "ID": ("id-ID", "id"), "US": ("en-US", "us"),
    "CA": ("en-CA", "ca"), "MX": ("es-MX", "mx"),
    "BR": ("pt-BR", "br"), "AR": ("es-AR", "ar"),
    "CL": ("es-CL", "cl"), "CO": ("es-CO", "co"),
    "PE": ("es-PE", "pe"), "UK": ("en-GB", "gb"),
    "IE": ("en-IE", "ie"), "DE": ("de-DE", "de"),
    "FR": ("fr-FR", "fr"), "IT": ("it-IT", "it"),
    "ES": ("es-ES", "es"), "NL": ("nl-NL", "nl"),
    "BE": ("nl-BE", "be"), "CH": ("de-CH", "ch"),
    "AT": ("de-AT", "at"), "PL": ("pl-PL", "pl"),
    "SE": ("sv-SE", "se"), "NO": ("nb-NO", "no"),
    "DK": ("da-DK", "dk"), "FI": ("fi-FI", "fi"),
    "PT": ("pt-PT", "pt"), "CZ": ("cs-CZ", "cz"),
    "RO": ("ro-RO", "ro"), "HU": ("hu-HU", "hu"),
    "GR": ("el-GR", "gr"), "UA": ("uk-UA", "ua"),
    "RU": ("ru-RU", "ru"), "TR": ("tr-TR", "tr"),
    "IN": ("en-IN", "in"), "IL": ("he-IL", "il"),
    "SA": ("ar-SA", "sa"), "EG": ("ar-EG", "eg"),
    "JP": ("ja-JP", "jp"), "KR": ("ko-KR", "kr"),
    "TW": ("zh-TW", "tw"), "HK": ("zh-HK", "hk"),
    "SG": ("en-SG", "sg"), "MY": ("ms-MY", "my"),
    "TH": ("th-TH", "th"), "VN": ("vi-VN", "vn"),
    "PH": ("en-PH", "ph"), "AU": ("en-AU", "au"),
    "NZ": ("en-NZ", "nz"), "ZA": ("en-ZA", "za"),
    "AE": ("en-AE", "ae"),
}

# Provider codes do not follow one uniform language/country convention.
# SA, EG, and AE do not have a country-specific kl value; use global results.
# Reference: https://duckduckgo.com/duckduckgo-help-pages/settings/params/
DDG_REGIONS = {
    "ID": "id-id", "US": "us-en", "CA": "ca-en", "MX": "mx-es",
    "BR": "br-pt", "AR": "ar-es", "CL": "cl-es", "CO": "co-es",
    "PE": "pe-es", "UK": "uk-en", "IE": "ie-en", "DE": "de-de",
    "FR": "fr-fr", "IT": "it-it", "ES": "es-es", "NL": "nl-nl",
    "BE": "be-nl", "CH": "ch-de", "AT": "at-de", "PL": "pl-pl",
    "SE": "se-sv", "NO": "no-no", "DK": "dk-da", "FI": "fi-fi",
    "PT": "pt-pt", "CZ": "cz-cs", "RO": "ro-ro", "HU": "hu-hu",
    "GR": "gr-el", "UA": "ua-uk", "RU": "ru-ru", "TR": "tr-tr",
    "IN": "in-en", "IL": "il-he", "JP": "jp-jp", "KR": "kr-kr",
    "TW": "tw-tzh", "HK": "hk-tzh", "SG": "sg-en", "MY": "my-en",
    "TH": "th-en", "VN": "vn-vi", "PH": "ph-en", "AU": "au-en",
    "NZ": "nz-en", "ZA": "za-en",
}
DDG_REGION_FALLBACKS = frozenset(SEARCH_REGIONS) - DDG_REGIONS.keys()
BING_HOSTS = {"bing.com", "www.bing.com"}
DDG_HOSTS = {"duckduckgo.com", "www.duckduckgo.com", "html.duckduckgo.com"}
SEARCH_HOSTS = BING_HOSTS | DDG_HOSTS


def duckduckgo_region(region: str) -> str:
    """Translate our country code to kl, explicitly falling back to worldwide."""
    country = region.upper()
    return DDG_REGIONS.get("UK" if country == "GB" else country, "wt-wt")


@dataclass
class ResultRecord:
    keyword: str
    region: str
    engine: str
    query: str
    url: str
    found_at: str


@dataclass
class SearchResult:
    records: list[ResultRecord] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    requests: int = 0
    failed_requests: int = 0
    successful_requests: int = 0
    interrupted: bool = False

    @property
    def status(self) -> str:
        if self.errors or self.interrupted:
            return "partial" if self.successful_requests or self.records else "failed"
        return "success"


class RateLimiter:
    """Reserve request starts across all workers, independently per provider."""

    def __init__(self, delay: float) -> None:
        if not math.isfinite(delay) or delay < 0:
            raise ValueError("delay harus finite dan >= 0")
        self.delay = delay
        self._lock = threading.Lock()
        self._next: dict[str, float] = {}

    def acquire(self, engine: str, stop_event: threading.Event | None = None) -> bool:
        while stop_event is None or not stop_event.is_set():
            with self._lock:
                now = time.monotonic()
                remaining = self._next.get(engine, 0) - now
                if remaining <= 0:
                    self._next[engine] = now + self.delay
                    return True
            # Short waits allow another worker's Retry-After to extend the pause.
            if stop_event is not None:
                stop_event.wait(min(remaining, 0.25))
            else:
                time.sleep(min(remaining, 0.25))
        return False

    def defer(self, engine: str, seconds: float) -> None:
        if not math.isfinite(seconds) or seconds <= 0:
            return
        with self._lock:
            self._next[engine] = max(
                self._next.get(engine, 0), time.monotonic() + seconds
            )


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.result_links: list[str] = []
        self._bing_items: list[bool] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        classes = set((attributes.get("class") or "").split())
        if tag == "li":
            self._bing_items.append("b_algo" in classes or any(self._bing_items))
        if tag != "a" or not attributes.get("href"):
            return
        link = html.unescape(attributes["href"] or "")
        self.links.append(link)
        if any(self._bing_items) or "result__a" in classes or "b_algo" in classes:
            self.result_links.append(link)

    def handle_endtag(self, tag: str) -> None:
        if tag == "li" and self._bing_items:
            self._bing_items.pop()


def normalize_url(value: str) -> str | None:
    """Preserve resource identity while normalizing only scheme and hostname."""
    try:
        value = value.strip()
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            return None
        parsed = urlparse(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        hostname = parsed.hostname.lower()
        if any(char.isspace() for char in hostname):
            return None
        # Accessing .port validates malformed ports rather than crashing a scan.
        port = parsed.port
        if ":" in hostname:
            hostname = f"[{hostname}]"
        userinfo = parsed.netloc.rsplit("@", 1)[0] + "@" if "@" in parsed.netloc else ""
        netloc = userinfo + hostname + (f":{port}" if port is not None else "")
        return urlunparse((
            parsed.scheme.lower(), netloc, parsed.path or "/", parsed.params,
            parsed.query, "",
        ))
    except (ValueError, UnicodeError, AttributeError):
        return None


def unwrap_result_url(value: str, base_url: str | None = None) -> str | None:
    """Decode redirects only at known provider redirect endpoints."""
    try:
        absolute = urljoin(base_url, value) if base_url else value
        parsed = urlparse(absolute)
        host = (parsed.hostname or "").lower()
        query = parse_qs(parsed.query)
        target = None
        if host in DDG_HOSTS and parsed.path.rstrip("/") == "/l":
            target = query.get("uddg", [None])[0]
        elif host in BING_HOSTS and parsed.path.rstrip("/") in {"/ck/a", "/aclick"}:
            target = query.get("url", [None])[0]
            encoded = query.get("u", [""])[0]
            if target is None and encoded.startswith("a1"):
                encoded = encoded[2:]
                encoded += "=" * (-len(encoded) % 4)
                try:
                    target = base64.b64decode(
                        encoded, altchars=b"-_", validate=True
                    ).decode("utf-8")
                except (ValueError, binascii.Error, UnicodeDecodeError):
                    return None
            elif target is None and encoded.startswith(("http://", "https://")):
                target = encoded
        return normalize_url(target or absolute)
    except (ValueError, UnicodeError):
        return None


def domain_from_url(url: str) -> str:
    try:
        hostname = (urlparse(url).hostname or "").lower()
        return hostname[4:] if hostname.startswith("www.") else hostname
    except ValueError:
        return ""


def search_queries(keyword: str) -> list[str]:
    keyword = keyword.strip()
    queries = [keyword]
    # Quoting operators or an existing expression changes their meaning.
    if " " in keyword and not re.search(r'[":()]|\b(?:OR|AND|NOT)\b', keyword):
        queries.append(f'"{keyword}"')
    return queries


def _retry_after(headers: object) -> float:
    value = headers.get("Retry-After") if headers is not None else None
    if not value:
        return 0
    try:
        seconds = float(value)
        return max(0, seconds) if math.isfinite(seconds) else 0
    except (ValueError, TypeError):
        try:
            instant = parsedate_to_datetime(value)
            if instant.tzinfo is None:
                instant = instant.replace(tzinfo=timezone.utc)
            return max(0, (instant - datetime.now(timezone.utc)).total_seconds())
        except (ValueError, TypeError, OverflowError):
            return 0


def _is_challenge(body: str) -> bool:
    lower = body.lower()
    return bool(
        re.search(r'(?:src|action)\s*=\s*[\"\'][^\"\']*anomaly\.js', lower)
        or re.search(r'id\s*=\s*[\"\'](?:challenge-form|b_captcha)[\"\']', lower)
        or re.search(r'class\s*=\s*[\"\'][^\"\']*anomaly-modal__', lower)
    )


def search_keyword(
    keyword: str,
    max_results: int,
    timeout: int,
    delay: float = 0,
    language: str = "en-US",
    market: str = "us",
    extra_pages: int = DEFAULT_EXTRA_PAGES,
    *,
    region: str = "US",
    limiter: RateLimiter | None = None,
    stop_event: threading.Event | None = None,
    url_filter: Callable[[str], bool] | None = None,
) -> SearchResult:
    """Collect limited unique URLs while preserving every selected provenance."""
    result = SearchResult()
    limiter = limiter if limiter is not None else RateLimiter(delay)
    page_count = (max_results + 9) // 10 + extra_pages
    page_urls: list[deque[str]] = []
    candidates: dict[tuple[str, str, str], ResultRecord] = {}

    def finish(interrupted: bool = False) -> SearchResult:
        if interrupted:
            result.interrupted = True
            result.errors.append({
                "keyword": keyword, "region": region, "engine": "scan",
                "message": "Pencarian dihentikan sebelum semua request selesai",
                "type": "cancelled",
            })
        # Select across offsets, instead of letting the first page fill the cap.
        remaining = deque(deque(urls) for urls in page_urls if urls)
        selected: set[str] = set()
        while remaining and len(selected) < max_results:
            urls = remaining.popleft()
            selected.add(urls.popleft())
            if urls:
                remaining.append(urls)
        result.records = [record for record in candidates.values() if record.url in selected]
        return result

    for page in range(page_count):
        offset = page * 10
        offset_urls: deque[str] = deque()
        offset_seen: set[str] = set()
        page_urls.append(offset_urls)
        for query in search_queries(keyword):
            endpoints = (
                ("bing", "https://www.bing.com/search?" + urlencode({
                    "q": query, "first": offset + 1, "count": 10,
                    "setlang": language, "cc": market,
                })),
                ("duckduckgo", "https://html.duckduckgo.com/html?" + urlencode({
                    "q": query, "s": offset, "dc": offset + 1,
                    "kl": duckduckgo_region(market),
                })),
            )
            for engine, endpoint in endpoints:
                body = None
                failure = ""
                http_status = None
                attempts = 0
                for attempt in range(REQUEST_RETRIES):
                    if not limiter.acquire(engine, stop_event):
                        return finish(interrupted=True)
                    attempts += 1
                    result.requests += 1
                    try:
                        request = Request(endpoint, headers={"User-Agent": USER_AGENT})
                        with urlopen(request, timeout=timeout) as response:
                            content = response.read(4 * 1024 * 1024 + 1)
                            if len(content) > 4 * 1024 * 1024:
                                raise OSError("Respons pencarian melebihi 4 MiB")
                            content = content.decode("utf-8", errors="replace")
                            if _is_challenge(content):
                                result.failed_requests += 1
                                failure = "Mesin pencari meminta verifikasi manusia"
                                break
                            body = content
                            break
                    except HTTPError as error:
                        result.failed_requests += 1
                        http_status = error.code
                        failure = f"HTTP {error.code}"
                        retry_wait = max(
                            RETRY_BACKOFF * (2 ** attempt), _retry_after(error.headers)
                        )
                        if error.code in {429, 500, 502, 503, 504}:
                            limiter.defer(engine, retry_wait)
                        error.close()
                        if error.code not in {429, 500, 502, 503, 504}:
                            break
                    except OSError as error:
                        result.failed_requests += 1
                        failure = str(error)
                        limiter.defer(engine, RETRY_BACKOFF * (2 ** attempt))
                if body is None:
                    error = {
                        "keyword": keyword, "region": region, "engine": engine,
                        "query": query, "page": page + 1, "message": failure,
                        "attempts": attempts,
                    }
                    if http_status is not None:
                        error["status_code"] = http_status
                    result.errors.append(error)
                    continue
                parser = LinkParser()
                try:
                    parser.feed(body)
                except (ValueError, AssertionError) as error:
                    result.failed_requests += 1
                    result.errors.append({
                        "keyword": keyword, "region": region, "engine": engine,
                        "query": query, "page": page + 1,
                        "message": f"HTML tidak dapat diparse: {error}",
                    })
                    continue
                result.successful_requests += 1
                found_at = datetime.now(timezone.utc).isoformat()
                for link in parser.result_links:
                    url = unwrap_result_url(link, endpoint)
                    if not url or urlparse(url).hostname in SEARCH_HOSTS:
                        continue
                    if url_filter is not None and not url_filter(url):
                        continue
                    key = (engine, query, url)
                    if key not in candidates:
                        candidates[key] = ResultRecord(
                            keyword, region, engine, query, url, found_at
                        )
                    if url not in offset_seen:
                        offset_seen.add(url)
                        offset_urls.append(url)
    return finish()


_DNS_PROGRAM = """
import json, socket, sys
try:
    addresses = sorted({r[4][0] for r in socket.getaddrinfo(sys.argv[1], None, socket.AF_INET)})
    print(json.dumps({'addresses': addresses}))
except OSError as error:
    print(json.dumps({'error': str(error)}))
"""


def resolve_domain(domain: str, timeout: int) -> tuple[list[str], str | None]:
    """Bound native getaddrinfo with a killable child process, never global state."""
    try:
        return [str(ipaddress.ip_address(domain))], None
    except ValueError:
        pass
    try:
        completed = subprocess.run(
            [sys.executable, "-I", "-c", _DNS_PROGRAM, domain],
            capture_output=True, text=True, timeout=timeout, check=True,
        )
        payload = json.loads(completed.stdout)
        if payload.get("error"):
            return [], str(payload["error"])
        addresses = sorted(
            {str(ipaddress.IPv4Address(value)) for value in payload["addresses"]},
            key=ipaddress.IPv4Address,
        )
        return addresses, None if addresses else "Tidak ada record IPv4"
    except subprocess.TimeoutExpired:
        return [], f"DNS timeout setelah {timeout} detik"
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        return [], f"Resolusi DNS gagal: {error}"


def resolve_domain_ips(domain: str, timeout: int) -> list[str]:
    return resolve_domain(domain, timeout)[0]
