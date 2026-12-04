#!/usr/bin/env python3
"""Search public URLs with durable page checkpoints and bounded scan runs."""

from __future__ import annotations

import argparse
from collections import deque
from concurrent.futures import CancelledError, FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass
import ipaddress
import math
from pathlib import Path
from queue import Empty, Queue
import re
import sqlite3
import sys
import threading
import time
from urllib.parse import unquote, urlparse

from keyword_search import (
    DEFAULT_DELAY, DEFAULT_EXTRA_PAGES, DEFAULT_MAX_RESULTS, DEFAULT_TIMEOUT,
    DDG_REGION_FALLBACKS, ENGINES, SEARCH_REGIONS, RateLimiter,
    ScanController, SearchResult, localize_error, resolve_domain, search_keyword, search_queries,
)
from scan_store import SessionStore

DEFAULT_KEYWORDS_FILE = Path(__file__).with_name("keyword.txt")
DEFAULT_OUTPUT_DIR = Path(__file__).with_name("scan_results")
MAX_THREADS = 10


def wording(lang: str, english: str, indonesian: str) -> str:
    return indonesian if lang == "id" else english


class CLIError(ValueError):
    def __init__(self, english: str, indonesian: str) -> None:
        super().__init__(english)
        self.indonesian = indonesian

    def localized(self, lang: str) -> str:
        return self.indonesian if lang == "id" else str(self)


def load_keywords(path: Path) -> list[str]:
    with path.open("r", encoding="utf-8-sig") as source:
        return list(dict.fromkeys(line.strip() for line in source
                                  if line.strip() and not line.lstrip().startswith("#")))


def choose_regions(lang: str = "en") -> list[str]:
    region_names = list(SEARCH_REGIONS)
    print(wording(lang, "\nChoose search regions:", "\nPilih region pencarian:"))
    for index, region in enumerate(region_names, start=1):
        print(f"  {index:>2}. {region}")
    print(wording(lang, "   0. All regions", "   0. Semua region"))
    while True:
        selection = input(wording(lang, "\nRegion numbers (e.g. 1 or 1,3,10): ",
                                  "\nNomor region (contoh: 1 atau 1,3,10): ")).strip()
        if selection == "0":
            return region_names
        try:
            indexes = list(dict.fromkeys(int(x) for x in selection.replace(",", " ").split()))
            if indexes and all(1 <= x <= len(region_names) for x in indexes):
                return [region_names[x - 1] for x in indexes]
        except ValueError:
            pass
        print(wording(lang, f"[!] Choose 1 through {len(region_names)}, or 0 for all.",
                      f"[!] Pilih nomor 1 sampai {len(region_names)}, atau 0 untuk semua."))


def normalize_domain_filter(value: str) -> str:
    value = value.strip().lower().removeprefix("*.").lstrip(".").rstrip(".")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise CLIError(f"Invalid domain filter: {value}", f"Domain filter tidak valid: {value}") from error
    if len(value) > 253 or not value or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in value.split(".")
    ):
        raise CLIError(f"Invalid domain filter: {value}; use a hostname without a URL/path",
                       f"Domain filter tidak valid: {value}; gunakan hostname tanpa URL/path")
    return value


def parse_extensions(values: list[str]) -> list[str]:
    extensions = []
    for group in values:
        for value in group.split(","):
            value = value.strip().lower().lstrip(".")
            if not re.fullmatch(r"[a-z0-9][a-z0-9._+-]*", value):
                raise CLIError(f"Invalid extension: {value!r}", f"Ekstensi tidak valid: {value!r}")
            if value not in extensions:
                extensions.append(value)
    return extensions


def parse_engines(values: list[str] | None) -> list[str]:
    if values is None:
        return list(ENGINES)
    engines = list(dict.fromkeys(part.strip().lower() for value in values for part in value.split(",")))
    if not engines or any(engine not in ENGINES for engine in engines):
        raise CLIError("--engines must contain bing and/or duckduckgo", "--engines harus berisi bing dan/atau duckduckgo")
    return engines


@dataclass(frozen=True)
class URLFilter:
    include_domains: tuple[str, ...] = ()
    exclude_domains: tuple[str, ...] = ()
    extensions: tuple[str, ...] = ()

    @staticmethod
    def matches(host: str, domain: str) -> bool:
        return host == domain or host.endswith("." + domain)

    def __call__(self, url: str) -> bool:
        try:
            parsed = urlparse(url)
            host = normalize_domain_filter(parsed.hostname or "")
        except ValueError:
            return False
        if any(self.matches(host, value) for value in self.exclude_domains):
            return False
        if self.include_domains and not any(self.matches(host, value) for value in self.include_domains):
            return False
        return not self.extensions or any(unquote(parsed.path).lower().endswith("." + ext) for ext in self.extensions)


def build_parser(lang: str = "en") -> argparse.ArgumentParser:
    def m(en, id):
        return wording(lang, en, id)
    parser = argparse.ArgumentParser(add_help=False,
        description=m("Search public URLs with resumable page checkpoints.", "Cari URL publik dengan checkpoint halaman yang dapat dilanjutkan."))
    parser._positionals.title = m("positional arguments", "argumen posisi")
    parser._optionals.title = m("options", "opsi")
    parser.add_argument("-h", "--help", action="help", help=m("Show this help message and exit", "Tampilkan bantuan lalu keluar"))
    parser.add_argument("--lang", choices=("en", "id"), help=m("CLI language (new sessions: en)", "Bahasa CLI (sesi baru: en)"))
    parser.add_argument("keywords", nargs="*", help=m("Direct keywords; can combine with --file", "Keyword langsung; dapat digabung dengan --file"))
    parser.add_argument("-f", "--file", type=Path, help=m("Keyword file; keyword.txt when no other input", "File keyword; otomatis keyword.txt jika tidak ada input"))
    parser.add_argument("-o", "--output", type=Path, help=m("Parent directory for new sessions (default: scan_results)", "Folder induk sesi baru (default: scan_results)"))
    parser.add_argument("--resume", type=Path, metavar="SESSION_DIR", help=m("Resume saved scan settings", "Lanjutkan sesi dengan konfigurasi tersimpan"))
    parser.add_argument("--compare", type=Path, metavar="PREVIOUS_DIR", help=m("Compare against an earlier session or legacy output", "Bandingkan dengan sesi atau output lama"))
    parser.add_argument("--engines", nargs="+", metavar="ENGINE", help=m("bing,duckduckgo (default: both); comma or space separated", "bing,duckduckgo (default: keduanya); pisahkan koma atau spasi"))
    parser.add_argument("--max-results", type=int, help=m(f"Unique URL cap per keyword/region (default: {DEFAULT_MAX_RESULTS})", f"Batas URL unik per keyword/region (default: {DEFAULT_MAX_RESULTS})"))
    parser.add_argument("--extra-pages", type=int, help=m(f"Additional pages per query/engine (default: {DEFAULT_EXTRA_PAGES})", f"Halaman tambahan per query/engine (default: {DEFAULT_EXTRA_PAGES})"))
    parser.add_argument("--timeout", type=int, help=m(f"HTTP and DNS timeout in seconds (default: {DEFAULT_TIMEOUT})", f"Timeout HTTP dan DNS dalam detik (default: {DEFAULT_TIMEOUT})"))
    parser.add_argument("--delay", type=float, help=m(f"Shared request gap per engine (default: {DEFAULT_DELAY})", f"Jeda request bersama per engine (default: {DEFAULT_DELAY})"))
    parser.add_argument("--workers", type=int, help=m(f"Maximum parallel search jobs (default: {MAX_THREADS})", f"Jumlah pekerjaan pencarian paralel (default: {MAX_THREADS})"))
    parser.add_argument("--regions", nargs="+", metavar="REGION", help=m("Region codes (e.g. ID US), or ALL", "Kode region (contoh: ID US), atau ALL"))
    parser.add_argument("--include-domain", action="append", help=m("Include hostname and subdomains; repeatable", "Sertakan hostname dan subdomain; dapat diulang"))
    parser.add_argument("--exclude-domain", action="append", help=m("Exclude hostname and subdomains; repeatable", "Kecualikan hostname dan subdomain; dapat diulang"))
    parser.add_argument("--extensions", action="append", help=m("URL path extensions, e.g. pdf,docx", "Ekstensi path URL, contoh: pdf,docx"))
    parser.add_argument("--no-dns", action="store_const", const=True, default=None, help=m("Skip DNS resolution", "Lewati resolusi DNS"))
    parser.add_argument("--ipv6", action="store_const", const=True, default=None, help=m("Resolve IPv6 as well as IPv4", "Resolusi IPv6 beserta IPv4"))
    parser.add_argument("--request-budget", type=int, metavar="N", help=m("Maximum HTTP attempts per invocation, including retries", "Batas percobaan HTTP per pemanggilan, termasuk retry"))
    parser.add_argument("--max-duration", type=float, metavar="SECONDS", help=m("Pause this invocation after this duration", "Jeda pemanggilan ini setelah durasi tersebut"))
    parser.add_argument("--dry-run", action="store_true", help=m("Preview remaining work without network or file changes", "Lihat rencana tanpa jaringan atau perubahan file"))
    return parser


def validate_limits(budget: int | None, duration: float | None) -> None:
    if budget is not None and budget < 1:
        raise CLIError("--request-budget must be greater than zero", "--request-budget harus lebih dari nol")
    if duration is not None and (not math.isfinite(duration) or duration <= 0):
        raise CLIError("--max-duration must be finite and greater than zero", "--max-duration harus finite dan lebih dari nol")


def new_config(args: argparse.Namespace) -> dict:
    lang = args.lang or "en"
    keywords = list(dict.fromkeys(value.strip() for value in args.keywords if value.strip()))
    keyword_file = args.file or (DEFAULT_KEYWORDS_FILE if not keywords else None)
    if keyword_file is not None:
        if keyword_file.is_file():
            keywords.extend(load_keywords(keyword_file))
        elif args.file:
            raise CLIError(f"Keyword file not found: {keyword_file}", f"File keyword tidak ditemukan: {keyword_file}")
    if not keywords:
        raise CLIError("Provide keywords or use --file", "Masukkan keyword atau gunakan --file")
    config = {
        "keywords": list(dict.fromkeys(keywords)), "lang": lang, "engines": parse_engines(args.engines),
        "max_results": args.max_results if args.max_results is not None else DEFAULT_MAX_RESULTS,
        "extra_pages": args.extra_pages if args.extra_pages is not None else DEFAULT_EXTRA_PAGES,
        "timeout": args.timeout if args.timeout is not None else DEFAULT_TIMEOUT,
        "delay": args.delay if args.delay is not None else DEFAULT_DELAY,
        "workers": args.workers if args.workers is not None else MAX_THREADS,
        "include_domains": list(dict.fromkeys(normalize_domain_filter(x) for x in args.include_domain or [])),
        "exclude_domains": list(dict.fromkeys(normalize_domain_filter(x) for x in args.exclude_domain or [])),
        "extensions": parse_extensions(args.extensions or []), "dns": not args.no_dns,
        "ipv6": bool(args.ipv6), "request_budget": args.request_budget, "max_duration": args.max_duration,
        "compare": str(args.compare.resolve()) if args.compare else None,
    }
    if (config["max_results"] < 1 or config["timeout"] < 1 or config["workers"] < 1
            or config["extra_pages"] < 0 or not math.isfinite(config["delay"]) or config["delay"] < 0):
        raise CLIError("--max-results/--timeout/--workers must be > 0; --extra-pages/--delay must be finite and >= 0",
                       "--max-results/--timeout/--workers harus > 0; --extra-pages/--delay harus finite dan >= 0")
    validate_limits(args.request_budget, args.max_duration)
    names = [name.upper() for name in args.regions] if args.regions else []
    if "ALL" in names:
        if names != ["ALL"]:
            raise CLIError("Use --regions ALL without other codes", "Gunakan --regions ALL tanpa kode region lain")
        names = list(SEARCH_REGIONS)
    if names and any(name not in SEARCH_REGIONS for name in names):
        raise CLIError("Unknown region; choices: " + ", ".join(SEARCH_REGIONS), "Region tidak dikenal; pilihan: " + ", ".join(SEARCH_REGIONS))
    if not names:
        if args.dry_run or not sys.stdin.isatty():
            raise CLIError("Specify --regions ID (or --regions ALL) for noninteractive runs", "Tentukan --regions ID (atau --regions ALL) untuk mode noninteraktif")
        names = choose_regions(lang)
    config["regions"] = list(dict.fromkeys(names))
    return config


def validate_resume_args(args: argparse.Namespace) -> None:
    flags = {"--file": args.file, "--output": args.output, "--regions": args.regions,
             "--max-results": args.max_results, "--extra-pages": args.extra_pages,
             "--timeout": args.timeout, "--delay": args.delay, "--workers": args.workers,
             "--include-domain": args.include_domain, "--exclude-domain": args.exclude_domain,
             "--extensions": args.extensions, "--no-dns": args.no_dns,
             "--ipv6": args.ipv6, "--engines": args.engines}
    conflicts = [name for name, value in flags.items() if value is not None]
    if args.keywords:
        conflicts.append("keywords")
    if conflicts:
        names = ", ".join(conflicts)
        raise CLIError("--resume uses saved scan settings; remove: " + names,
                       "--resume memakai konfigurasi tersimpan; hapus: " + names)
    validate_limits(args.request_budget, args.max_duration)


def request_estimate(config: dict, jobs: list[tuple[str, str]]) -> int:
    pages = (config["max_results"] + 9) // 10 + config["extra_pages"]
    return sum(len(search_queries(keyword)) * len(config.get("engines", ENGINES)) * pages for keyword, _ in jobs)


def print_plan(config: dict, jobs: list[tuple[str, str]], path: Path, *, dry_run: bool,
               remaining_requests: int | None = None) -> None:
    lang = config.get("lang", "en")
    requests = request_estimate(config, jobs) if remaining_requests is None else remaining_requests
    mode = "Dry-run" if dry_run else wording(lang, "Plan", "Rencana")
    print(wording(lang, f"[*] {mode}: {len(config['keywords'])} keywords, {len(config['regions'])} regions; {len(jobs)} jobs remaining",
                  f"[*] {mode}: {len(config['keywords'])} keyword, {len(config['regions'])} region; {len(jobs)} pekerjaan perlu diproses"))
    print(wording(lang, f"[*] Planned requests: {requests:,}; up to {requests * 3:,} attempts including retries",
                  f"[*] Request terencana: {requests:,}; maksimum {requests * 3:,} percobaan termasuk retry"))
    print(wording(lang, f"[*] Workers: {config['workers']}; shared gap per engine: {config['delay']}s; engines: {','.join(config['engines'])}",
                  f"[*] Worker: {config['workers']}; jeda bersama per engine: {config['delay']} detik; engine: {','.join(config['engines'])}"))
    print(f"[*] {wording(lang, 'Session/root', 'Sesi/folder induk')}: {path}")
    if config.get("request_budget") is not None or config.get("max_duration") is not None:
        print(wording(lang, f"[*] Per-run limits: HTTP attempts={config.get('request_budget')}; seconds={config.get('max_duration')}",
                      f"[*] Batas per pemanggilan: percobaan HTTP={config.get('request_budget')}; detik={config.get('max_duration')}"))
    fallbacks = sorted(set(config["regions"]) & DDG_REGION_FALLBACKS)
    if fallbacks and "duckduckgo" in config["engines"]:
        print(wording(lang, f"[!] DuckDuckGo uses worldwide results for {', '.join(fallbacks)}.", f"[!] DuckDuckGo memakai region global untuk {', '.join(fallbacks)}."))
    if dry_run:
        print(wording(lang, "[*] No requests or file changes. Result counts and duration are unknown.",
                      "[*] Tidak ada request atau perubahan file. Jumlah hasil dan durasi belum dapat dipastikan."))


def progress(store: SessionStore, completed: int, total: int, start: float, active: int, lang: str) -> None:
    stats = store.stats()
    elapsed = time.monotonic() - start
    print(wording(lang, f"[*] Progress {completed}/{total} jobs; active {active}; {stats['urls']} URLs / {stats['domains']} domains / {stats['ips']} IPs; "
                  f"{stats['requests']} recorded requests ({stats['failed_requests']} failed); elapsed {elapsed:.1f}s",
                  f"[*] Progres {completed}/{total} pekerjaan; aktif {active}; {stats['urls']} URL / {stats['domains']} domain / {stats['ips']} IP; "
                  f"{stats['requests']} request tersimpan ({stats['failed_requests']} gagal); durasi {elapsed:.1f}s"), flush=True)


def run_scan(store: SessionStore, runtime: dict | None = None) -> tuple[str, str | None]:
    config = {**store.config, **(runtime or {})}
    lang = config["lang"]
    jobs = deque(store.pending_jobs())
    total = len(config["keywords"]) * len(config["regions"])
    completed = total - len(jobs)
    controller = ScanController(config.get("request_budget"), config.get("max_duration"))
    stop = controller.stop_event
    limiter = RateLimiter(config["delay"])
    url_filter = URLFilter(tuple(config["include_domains"]), tuple(config["exclude_domains"]), tuple(config["extensions"]))
    dns_queue = deque(store.hostnames_needing_dns() if config["dns"] else [])
    events = Queue()
    page_jobs = set()
    search_pool = ThreadPoolExecutor(max_workers=config["workers"], thread_name_prefix="search")
    dns_workers = min(32, max(1, config["workers"] * 2))
    dns_pool = ThreadPoolExecutor(max_workers=dns_workers, thread_name_prefix="dns")
    searches, resolutions = {}, {}
    interrupted = False
    started = last_progress = time.monotonic()

    def drain_pages():
        while True:
            try:
                page = events.get_nowait()
            except Empty:
                return
            hosts = store.record_page(page.keyword, page.region, page.engine, page.query, page.page,
                                      [asdict(record) for record in page.records], page.status,
                                      page.errors, page.requests, page.failed_requests)
            page_jobs.add((page.keyword, page.region))
            if config["dns"]:
                dns_queue.extend(hosts)

    def resolve_one(hostname):
        # The worker can start well after submission. Recheck the limit here.
        if not controller.check():
            raise CancelledError()
        remaining = controller.remaining_seconds()
        timeout = config["timeout"] if remaining is None else min(config["timeout"], max(0.001, remaining))
        return resolve_domain(hostname, timeout, ipv6=True) if config.get("ipv6") else resolve_domain(hostname, timeout)

    try:
        while jobs or searches or dns_queue or resolutions or not events.empty():
            try:
                controller.check()
                drain_pages()
                while jobs and len(searches) < config["workers"] and not stop.is_set():
                    keyword, region = jobs.popleft()
                    language, market = SEARCH_REGIONS[region]
                    future = search_pool.submit(
                        search_keyword, keyword, config["max_results"], config["timeout"],
                        config["delay"], language, market, config["extra_pages"],
                        region=region, limiter=limiter, stop_event=stop, url_filter=url_filter,
                        engines=config["engines"], completed_pages=store.successful_pages(keyword, region),
                        on_page=events.put, controller=controller,
                    )
                    searches[future] = (keyword, region)
                while dns_queue and len(resolutions) < dns_workers * 2 and not stop.is_set():
                    hostname = dns_queue.popleft()
                    resolutions[dns_pool.submit(resolve_one, hostname)] = hostname
                active = set(searches) | set(resolutions)
                if not active:
                    break
                done, _ = wait(active, timeout=0.2, return_when=FIRST_COMPLETED)
                drain_pages()
                for future in done:
                    if future in searches:
                        keyword, region = searches.pop(future)
                        if future.cancelled():
                            continue
                        try:
                            outcome = future.result()
                        except (CancelledError, InterruptedError):
                            continue
                        except Exception as error:
                            outcome = SearchResult(errors=[{"engine": "internal", "message": str(error)}])
                        # All callbacks precede Future completion. Persist them before job status.
                        drain_pages()
                        status = outcome.status
                        if (keyword, region) in page_jobs or not outcome.requests:
                            status = store.finish_job(keyword, region, status, outcome.errors)
                        else:
                            # Supports older integrations returning a complete job without page events.
                            hosts = store.record_job(keyword, region, [asdict(row) for row in outcome.records],
                                                     outcome.status, outcome.errors, outcome.requests, outcome.failed_requests)
                            if config["dns"]:
                                dns_queue.extend(hosts)
                        completed += 1
                        print(f"[{completed}/{total}] {region}/{keyword}: {status}", flush=True)
                        for error in outcome.errors:
                            message = localize_error(str(error.get("message", error)), lang)
                            print(f"[!] {region}/{keyword} [{error.get('engine', '?')}]: {message}", file=sys.stderr, flush=True)
                    else:
                        hostname = resolutions.pop(future)
                        if future.cancelled():
                            continue
                        try:
                            ips, error = future.result()
                        except CancelledError:
                            continue
                        except Exception as exc:
                            ips, error = [], str(exc)
                        store.record_dns(hostname, ips, error)
                        if error:
                            print(f"[!] DNS {hostname}: {localize_error(error, lang)}", file=sys.stderr, flush=True)
                if time.monotonic() - last_progress >= 5:
                    progress(store, completed, total, started, len(searches) + len(resolutions), lang)
                    last_progress = time.monotonic()
            except KeyboardInterrupt:
                if interrupted:
                    raise
                interrupted = True
                stop.set()
                print(wording(lang, "\n[!] Stopping new work and saving in-flight results...",
                              "\n[!] Menghentikan pekerjaan baru dan menyimpan hasil yang masih berjalan..."), flush=True)
                for future in set(searches) | set(resolutions):
                    future.cancel()
    finally:
        stop.set()
        search_pool.shutdown(wait=True, cancel_futures=True)
        dns_pool.shutdown(wait=True, cancel_futures=True)
        controller.close()
        drain_pages()
    progress(store, completed, total, started, 0, lang)
    if interrupted:
        return "interrupted", "keyboard_interrupt"
    pending = store.pending_jobs() or (config["dns"] and store.hostnames_needing_dns())
    if controller.reason and pending:
        return "paused", controller.reason
    stats = store.stats()
    if pending or stats["jobs_failed"] or stats["jobs_partial"] or stats["dns_failed"]:
        return ("failed" if stats["jobs_failed"] == total else "partial"), None
    return "success", None


def main(argv: list[str] | None = None) -> int:
    early = argparse.ArgumentParser(add_help=False)
    early.add_argument("--lang")
    known, _ = early.parse_known_args(argv)
    lang = "id" if known.lang == "id" else "en"
    parser = build_parser(lang)
    args = parser.parse_args(argv)
    store = None
    try:
        if args.resume:
            validate_resume_args(args)
            store = SessionStore.open(args.resume.resolve(), read_only=args.dry_run)
            config = dict(store.config)
            jobs, path = store.pending_jobs(), store.path
        else:
            config = new_config(args)
            jobs = [(keyword, region) for keyword in config["keywords"] for region in config["regions"]]
            path = (args.output or DEFAULT_OUTPUT_DIR).resolve()
        for key in ("lang", "request_budget", "max_duration"):
            if getattr(args, key) is not None:
                config[key] = getattr(args, key)
        lang = config["lang"]
        baseline = args.compare.resolve() if args.compare else (Path(config["compare"]) if config.get("compare") else None)
        if baseline is not None:
            SessionStore.validate_baseline(baseline)
            if args.resume and baseline.resolve() == store.path.resolve():
                raise CLIError("Choose a different baseline session", "Pilih sesi pembanding yang berbeda")
        remaining_requests = store.remaining_request_count() if store else None
        if args.dry_run:
            print_plan(config, jobs, path, dry_run=True, remaining_requests=remaining_requests)
            if store and config["dns"]:
                print(wording(lang, f"[*] Hostnames awaiting DNS: {len(store.hostnames_needing_dns())}",
                              f"[*] Hostname menunggu DNS: {len(store.hostnames_needing_dns())}"))
            return 0
        if store is None:
            store = SessionStore.create(path, config)
        print_plan(config, jobs, store.path, dry_run=False, remaining_requests=remaining_requests)
        store.export()
        try:
            status, reason = run_scan(store, {key: config[key] for key in ("lang", "request_budget", "max_duration")})
        except KeyboardInterrupt:
            status, reason = "interrupted", "keyboard_interrupt"
        store.finish(status, stop_reason=reason)
        if baseline:
            store.compare(baseline)
            print(f"[*] {wording(lang, 'Comparison', 'Perbandingan')}: {store.path / 'comparison.json'}")
        print(f"[+] {wording(lang, 'Status', 'Status')}: {status}; {wording(lang, 'results', 'hasil')}: {store.path}")
        if status in {"interrupted", "paused"}:
            print(f"[*] {wording(lang, 'Resume', 'Lanjutkan')}: python3 dork.py --resume \"{store.path}\"")
            if reason:
                print(f"[*] {wording(lang, 'Stop reason', 'Alasan berhenti')}: {reason}")
            return 130 if status == "interrupted" else 3
        return 0 if status == "success" else 1
    except CLIError as error:
        parser.error(error.localized(lang))
    except (ValueError, KeyError) as error:
        parser.error(str(error))
    except (OSError, RuntimeError, sqlite3.Error) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(wording(lang, "\n[!] Cancelled.", "\n[!] Dibatalkan."), file=sys.stderr)
        return 130
    finally:
        if store is not None:
            store.close()


if __name__ == "__main__":
    raise SystemExit(main())
