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
ENGINES = ("bing", "duckduckgo")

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


_ERROR_TRANSLATIONS = {
    "Search stopped before all requests completed": "Pencarian dihentikan sebelum semua request selesai",
    "Search response exceeds 4 MiB": "Respons pencarian melebihi 4 MiB",
    "Search engine requires human verification": "Mesin pencari meminta verifikasi manusia",
    "No IPv4 records": "Tidak ada record IPv4",
    "No A/AAAA records": "Tidak ada record A/AAAA",
    "delay must be finite and >= 0": "delay harus finite dan >= 0",
    "request_budget must be a positive integer": "request_budget harus berupa bilangan bulat positif",
    "max_duration must be finite and positive": "max_duration harus finite dan positif",
    "engines must contain bing and/or duckduckgo": "engines harus berisi bing dan/atau duckduckgo",
}


def localize_error(message: str, lang: str) -> str:
    """Translate app messages for display while retaining original system details."""
    if lang != "id":
        return message
    if message in _ERROR_TRANSLATIONS:
        return _ERROR_TRANSLATIONS[message]
    timeout = re.fullmatch(r"DNS timed out after (.+) seconds", message)
    if timeout:
        return f"DNS timeout setelah {timeout.group(1)} detik"
    for english, indonesian in (
        ("Could not parse HTML: ", "HTML tidak dapat diparse: "),
        ("DNS resolution failed: ", "Resolusi DNS gagal: "),
    ):
        if message.startswith(english):
            return indonesian + message[len(english):]
    return message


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
class PageResult:
    """One completed provider/query/page attempt, suitable for a checkpoint."""

    keyword: str
    region: str
    engine: str
    query: str
    page: int
    status: str
    records: list[ResultRecord] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    requests: int = 0
    failed_requests: int = 0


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


class ScanController:
    """Share request and elapsed-time limits across all search workers in a run."""

    def __init__(self, request_budget: int | None = None,
                 max_duration: float | None = None,
                 stop_event: threading.Event | None = None) -> None:
        if request_budget is not None and (type(request_budget) is not int or request_budget < 1):
            raise ValueError("request_budget must be a positive integer")
        if max_duration is not None and (not math.isfinite(max_duration) or max_duration <= 0):
            raise ValueError("max_duration must be finite and positive")
        self.request_budget = request_budget
        self.stop_event = stop_event if stop_event is not None else threading.Event()
        self._lock = threading.Lock()
        self._requests = 0
        self._reason: str | None = None
        self._deadline = None if max_duration is None else time.monotonic() + max_duration
        self._timer: threading.Timer | None = None
        if max_duration is not None:
            self._timer = threading.Timer(max_duration, self._expire)
            self._timer.daemon = True
            self._timer.start()

    @property
    def requests(self) -> int:
        with self._lock:
            return self._requests

    @property
    def reason(self) -> str | None:
        with self._lock:
            return self._reason

    def _expire(self) -> None:
        with self._lock:
            if not self.stop_event.is_set():
                self._reason = "max_duration"
                self.stop_event.set()

    def remaining_seconds(self) -> float | None:
        if self._deadline is None:
            return None
        return max(0.0, self._deadline - time.monotonic())

    def check(self) -> bool:
        if self._deadline is not None and time.monotonic() >= self._deadline:
            self._expire()
        return not self.stop_event.is_set()

    def _request_available_locked(self) -> bool:
        if self.stop_event.is_set():
            return False
        if self._deadline is not None and time.monotonic() >= self._deadline:
            self._reason = "max_duration"
            self.stop_event.set()
            return False
        if self.request_budget is not None and self._requests >= self.request_budget:
            self._reason = "request_budget"
            self.stop_event.set()
            return False
        return True

    def request_available(self) -> bool:
        """Check pending work before waiting for a provider's rate-limit slot."""
        with self._lock:
            return self._request_available_locked()

    def acquire_request(self) -> bool:
        """Count only an actual attempt, never a skipped page or throttling wait."""
        with self._lock:
            if not self._request_available_locked():
                return False
            self._requests += 1
            return True

    def close(self) -> None:
        if self._timer is not None:
            self._timer.cancel()

    def __enter__(self) -> ScanController:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class _RequestSignal:
    """An Event interface that checks a waiting request's budget without using it."""

    def __init__(self, controller: ScanController, external: threading.Event | None) -> None:
        self.controller = controller
        self.external = external

    def is_set(self) -> bool:
        if self.external is not None and self.external.is_set():
            self.controller.stop_event.set()
        return not self.controller.request_available()

    def wait(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while not self.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self.controller.stop_event.wait(min(remaining, 0.05))
        return True


class RateLimiter:
    """Reserve request starts across all workers, independently per provider."""

    def __init__(self, delay: float) -> None:
        if not math.isfinite(delay) or delay < 0:
            raise ValueError("delay must be finite and >= 0")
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


def hostname_from_url(url: str) -> str:
    """Return the DNS hostname, retaining www and normalizing international names."""
    try:
        hostname = (urlparse(url).hostname or "").lower().rstrip(".")
        if not hostname or any(char.isspace() or ord(char) < 32 for char in hostname):
            return ""
        try:
            return str(ipaddress.ip_address(hostname))
        except ValueError:
            return hostname.encode("idna").decode("ascii")
    except (ValueError, UnicodeError):
        return ""


def domain_from_url(url: str) -> str:
    hostname = hostname_from_url(url)
    return hostname[4:] if hostname.startswith("www.") else hostname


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
    engines: tuple[str, ...] | list[str] = ENGINES,
    completed_pages: set[tuple[str, str, int]] | None = None,
    on_page: Callable[[PageResult], None] | None = None,
    controller: ScanController | None = None,
) -> SearchResult:
    """Collect URLs and optionally checkpoint each provider/query/page independently.

    Page callbacks include all matching records. Their consumer applies the stable
    per-job cap as records are committed; aggregate-only callers retain selection
    across offsets. A page is skipped only when its key is in completed_pages.
    """
    if isinstance(engines, str) or not engines or any(engine not in ENGINES for engine in engines):
        raise ValueError("engines must contain bing and/or duckduckgo")
    engines = tuple(dict.fromkeys(engines))
    completed_pages = completed_pages or set()
    result = SearchResult()
    limiter = limiter if limiter is not None else RateLimiter(delay)
    page_count = (max_results + 9) // 10 + extra_pages
    page_urls: list[deque[str]] = []
    candidates: dict[tuple[str, str, str], ResultRecord] = {}
    signal = _RequestSignal(controller, stop_event) if controller is not None else stop_event

    def cancelled() -> bool:
        return bool((stop_event is not None and stop_event.is_set())
                    or (controller is not None and not controller.check()))

    def cancellation_error(engine: str = "scan", query: str = "", page: int | None = None) -> dict:
        reason = controller.reason if controller is not None else None
        return {
            "keyword": keyword, "region": region, "engine": engine,
            "query": query, "page": page,
            "message": "Search stopped before all requests completed",
            "type": reason or "cancelled",
        }

    def finish(interrupted: bool = False) -> SearchResult:
        if interrupted:
            result.interrupted = True
            result.errors.append(cancellation_error())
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
                if engine not in engines or (engine, query, page + 1) in completed_pages:
                    continue
                checkpoint = PageResult(keyword, region, engine, query, page + 1, "failed")
                body = None
                failure = ""
                http_status = None
                for attempt in range(REQUEST_RETRIES):
                    if (cancelled() or not limiter.acquire(engine, signal) or cancelled()
                            or (controller is not None and not controller.acquire_request())):
                        if checkpoint.requests:
                            checkpoint.status = "interrupted"
                            checkpoint.errors.append(cancellation_error(engine, query, page + 1))
                            if on_page is not None:
                                on_page(checkpoint)
                        return finish(interrupted=True)
                    checkpoint.requests += 1
                    result.requests += 1
                    try:
                        request = Request(endpoint, headers={"User-Agent": USER_AGENT})
                        request_timeout = timeout
                        if controller is not None:
                            remaining = controller.remaining_seconds()
                            if remaining is not None:
                                request_timeout = min(timeout, max(remaining, 0.001))
                        with urlopen(request, timeout=request_timeout) as response:
                            content = response.read(4 * 1024 * 1024 + 1)
                            if len(content) > 4 * 1024 * 1024:
                                raise OSError("Search response exceeds 4 MiB")
                            content = content.decode("utf-8", errors="replace")
                            if _is_challenge(content):
                                result.failed_requests += 1
                                checkpoint.failed_requests += 1
                                failure = "Search engine requires human verification"
                                break
                            body = content
                            break
                    except HTTPError as error:
                        result.failed_requests += 1
                        checkpoint.failed_requests += 1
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
                        checkpoint.failed_requests += 1
                        failure = str(error)
                        limiter.defer(engine, RETRY_BACKOFF * (2 ** attempt))
                if body is None:
                    error = {
                        "keyword": keyword, "region": region, "engine": engine,
                        "query": query, "page": page + 1, "message": failure,
                        "attempts": checkpoint.requests,
                    }
                    if http_status is not None:
                        error["status_code"] = http_status
                    result.errors.append(error)
                    checkpoint.errors.append(error)
                    if on_page is not None:
                        on_page(checkpoint)
                    continue
                parser = LinkParser()
                try:
                    parser.feed(body)
                except (ValueError, AssertionError) as error:
                    result.failed_requests += 1
                    checkpoint.failed_requests += 1
                    error_record = {
                        "keyword": keyword, "region": region, "engine": engine,
                        "query": query, "page": page + 1,
                        "message": f"Could not parse HTML: {error}",
                    }
                    result.errors.append(error_record)
                    checkpoint.errors.append(error_record)
                    if on_page is not None:
                        on_page(checkpoint)
                    continue
                result.successful_requests += 1
                checkpoint.status = "success"
                found_at = datetime.now(timezone.utc).isoformat()
                page_seen: set[str] = set()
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
                    if url not in page_seen:
                        page_seen.add(url)
                        checkpoint.records.append(ResultRecord(
                            keyword, region, engine, query, url, found_at
                        ))
                    if url not in offset_seen:
                        offset_seen.add(url)
                        offset_urls.append(url)
                if on_page is not None:
                    on_page(checkpoint)
    return finish()


_DNS_PROGRAM = """
import json, socket, sys
try:
    family = socket.AF_UNSPEC if sys.argv[1] == 'dual' else socket.AF_INET
    addresses = sorted({r[4][0] for r in socket.getaddrinfo(sys.argv[2], None, family)})
    print(json.dumps({'addresses': addresses}))
except OSError as error:
    print(json.dumps({'error': str(error)}))
"""


def resolve_domain(domain: str, timeout: int, ipv6: bool = False) -> tuple[list[str], str | None]:
    """Bound native getaddrinfo with a killable child process, never global state."""
    try:
        return [str(ipaddress.ip_address(domain))], None
    except ValueError:
        pass
    try:
        completed = subprocess.run(
            [sys.executable, "-I", "-c", _DNS_PROGRAM, "dual" if ipv6 else "ipv4", domain],
            capture_output=True, text=True, timeout=timeout, check=True,
        )
        payload = json.loads(completed.stdout)
        if payload.get("error"):
            return [], str(payload["error"])
        addresses = sorted(
            {str(ipaddress.ip_address(value)) for value in payload["addresses"]
             if ipv6 or ipaddress.ip_address(value).version == 4},
            key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))),
        )
        return addresses, None if addresses else ("No A/AAAA records" if ipv6 else "No IPv4 records")
    except subprocess.TimeoutExpired:
        return [], f"DNS timed out after {timeout} seconds"
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        return [], f"DNS resolution failed: {error}"


def resolve_domain_ips(domain: str, timeout: int, ipv6: bool = False) -> list[str]:
    return resolve_domain(domain, timeout, ipv6)[0]
