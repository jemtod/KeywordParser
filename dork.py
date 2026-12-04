#!/usr/bin/env python3
"""Cari URL publik, simpan asal hasil, dan lanjutkan sesi yang terputus."""

from __future__ import annotations

import argparse
from collections import deque
from concurrent.futures import CancelledError, FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass
import ipaddress
import math
from pathlib import Path
import re
import sqlite3
import sys
import threading
import time
from urllib.parse import unquote, urlparse

from keyword_search import (
    DEFAULT_DELAY, DEFAULT_EXTRA_PAGES, DEFAULT_MAX_RESULTS, DEFAULT_TIMEOUT,
    SEARCH_REGIONS, DDG_REGION_FALLBACKS, RateLimiter, SearchResult, domain_from_url,
    normalize_url, resolve_domain, resolve_domain_ips, search_keyword,
    search_queries, unwrap_result_url,
)
from scan_store import SessionStore

DEFAULT_KEYWORDS_FILE = Path(__file__).with_name("keyword.txt")
DEFAULT_OUTPUT_DIR = Path(__file__).with_name("scan_results")
MAX_THREADS = 10


def load_keywords(path: Path) -> list[str]:
    with path.open("r", encoding="utf-8-sig") as source:
        return list(dict.fromkeys(
            line.strip() for line in source
            if line.strip() and not line.lstrip().startswith("#")
        ))


def choose_regions() -> list[str]:
    region_names = list(SEARCH_REGIONS)
    print("\nPilih region pencarian:")
    for index, region in enumerate(region_names, start=1):
        print(f"  {index:>2}. {region}")
    print("   0. Semua region")
    while True:
        selection = input("\nNomor region (contoh: 1 atau 1,3,10): ").strip()
        if selection == "0":
            return region_names
        try:
            indexes = list(dict.fromkeys(int(x) for x in selection.replace(",", " ").split()))
            if indexes and all(1 <= x <= len(region_names) for x in indexes):
                return [region_names[x - 1] for x in indexes]
        except ValueError:
            pass
        print(f"[!] Pilih nomor 1 sampai {len(region_names)}, atau 0 untuk semua.")


def normalize_domain_filter(value: str) -> str:
    value = value.strip().lower().removeprefix("*.").lstrip(".").rstrip(".")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError(f"domain filter tidak valid: {value}") from error
    if len(value) > 253 or not value or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in value.split(".")
    ):
        raise ValueError(f"domain filter tidak valid: {value}; gunakan hostname tanpa URL/path")
    return value


def parse_extensions(values: list[str]) -> list[str]:
    extensions = []
    for group in values:
        for value in group.split(","):
            value = value.strip().lower().lstrip(".")
            if not re.fullmatch(r"[a-z0-9][a-z0-9._+-]*", value):
                raise ValueError(f"ekstensi tidak valid: {value!r}")
            if value not in extensions:
                extensions.append(value)
    return extensions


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
        return not self.extensions or any(
            unquote(parsed.path).lower().endswith("." + ext) for ext in self.extensions
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Cari URL/domain publik dengan sesi yang dapat dilanjutkan.",
    )
    parser.add_argument("keywords", nargs="*", help="Keyword langsung; dapat digabung dengan --file")
    parser.add_argument("-f", "--file", type=Path, help="File keyword; otomatis keyword.txt jika tidak ada input")
    parser.add_argument("-o", "--output", type=Path, help="Folder induk sesi baru (default: scan_results)")
    parser.add_argument("--resume", type=Path, metavar="SESSION_DIR", help="Lanjutkan sesi dengan konfigurasi tersimpan")
    parser.add_argument("--compare", type=Path, metavar="PREVIOUS_DIR", help="Bandingkan dengan sesi atau output lama")
    parser.add_argument("--max-results", type=int, help=f"Batas URL unik lolos filter per keyword/region (default: {DEFAULT_MAX_RESULTS})")
    parser.add_argument("--extra-pages", type=int, help=f"Halaman tambahan per query/engine (default: {DEFAULT_EXTRA_PAGES})")
    parser.add_argument("--timeout", type=int, help=f"Timeout request dan DNS dalam detik (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--delay", type=float, help=f"Jeda minimal bersama per mesin pencari (default: {DEFAULT_DELAY})")
    parser.add_argument("--workers", type=int, help=f"Jumlah maksimum pekerjaan/request pencarian paralel (default: {MAX_THREADS})")
    parser.add_argument("--regions", nargs="+", metavar="REGION", help="Kode region, misalnya ID US; ALL untuk semua")
    parser.add_argument("--include-domain", action="append", help="Terima domain beserta subdomain; dapat diulang")
    parser.add_argument("--exclude-domain", action="append", help="Kecualikan domain beserta subdomain; dapat diulang")
    parser.add_argument("--extensions", action="append", help="Ekstensi path URL, misalnya pdf,docx; dapat diulang")
    parser.add_argument("--no-dns", action="store_const", const=True, default=None, help="Lewati resolusi DNS")
    parser.add_argument("--dry-run", action="store_true", help="Tampilkan rencana tanpa request atau perubahan file")
    return parser


def new_config(args: argparse.Namespace) -> dict:
    keywords = [value.strip() for value in args.keywords if value.strip()]
    keyword_file = args.file or (DEFAULT_KEYWORDS_FILE if not keywords else None)
    if keyword_file is not None:
        if keyword_file.is_file():
            keywords.extend(load_keywords(keyword_file))
        elif args.file:
            raise ValueError(f"file keyword tidak ditemukan: {keyword_file}")
    keywords = list(dict.fromkeys(keywords))
    if not keywords:
        raise ValueError("masukkan keyword atau gunakan --file")
    config = {
        "keywords": keywords,
        "max_results": args.max_results if args.max_results is not None else DEFAULT_MAX_RESULTS,
        "extra_pages": args.extra_pages if args.extra_pages is not None else DEFAULT_EXTRA_PAGES,
        "timeout": args.timeout if args.timeout is not None else DEFAULT_TIMEOUT,
        "delay": args.delay if args.delay is not None else DEFAULT_DELAY,
        "workers": args.workers if args.workers is not None else MAX_THREADS,
        "include_domains": list(dict.fromkeys(normalize_domain_filter(x) for x in args.include_domain or [])),
        "exclude_domains": list(dict.fromkeys(normalize_domain_filter(x) for x in args.exclude_domain or [])),
        "extensions": parse_extensions(args.extensions or []),
        "dns": not args.no_dns,
        "compare": str(args.compare.resolve()) if args.compare else None,
    }
    if (config["max_results"] < 1 or config["timeout"] < 1 or config["workers"] < 1
            or config["extra_pages"] < 0 or not math.isfinite(config["delay"]) or config["delay"] < 0):
        raise ValueError("--max-results/--timeout/--workers harus > 0; --extra-pages/--delay harus >= 0 dan finite")
    names = [name.upper() for name in args.regions] if args.regions else []
    if "ALL" in names:
        if names != ["ALL"]:
            raise ValueError("gunakan --regions ALL tanpa kode region lain")
        names = list(SEARCH_REGIONS)
    if names and any(name not in SEARCH_REGIONS for name in names):
        raise ValueError("region tidak dikenal; pilihan: " + ", ".join(SEARCH_REGIONS))
    if not names:
        if args.dry_run or not sys.stdin.isatty():
            raise ValueError("tentukan --regions ID (atau --regions ALL) untuk mode noninteraktif")
        names = choose_regions()
    config["regions"] = list(dict.fromkeys(names))
    return config


def validate_resume_args(args: argparse.Namespace) -> None:
    flags = {
        "--file": args.file, "--output": args.output, "--regions": args.regions,
        "--max-results": args.max_results, "--extra-pages": args.extra_pages,
        "--timeout": args.timeout, "--delay": args.delay, "--workers": args.workers,
        "--include-domain": args.include_domain, "--exclude-domain": args.exclude_domain,
        "--extensions": args.extensions, "--no-dns": args.no_dns,
    }
    conflicts = [name for name, value in flags.items() if value is not None]
    if args.keywords:
        conflicts.append("keywords")
    if conflicts:
        raise ValueError("--resume memakai konfigurasi tersimpan; hapus: " + ", ".join(conflicts))


def request_estimate(config: dict, jobs: list[tuple[str, str]]) -> int:
    pages = (config["max_results"] + 9) // 10 + config["extra_pages"]
    return sum(len(search_queries(keyword)) * 2 * pages for keyword, _ in jobs)


def print_plan(config: dict, jobs: list[tuple[str, str]], path: Path, *, dry_run: bool) -> None:
    requests = request_estimate(config, jobs)
    print(f"[*] {'Dry-run' if dry_run else 'Rencana'}: {len(config['keywords'])} keyword, "
          f"{len(config['regions'])} region; {len(jobs)} pekerjaan perlu diproses")
    print(f"[*] Request terencana: {requests:,}; maksimum {requests * 3:,} percobaan termasuk retry")
    print(f"[*] Worker: {config['workers']}; jeda bersama per engine: {config['delay']} detik; "
          f"DNS: {'aktif' if config['dns'] else 'dilewati'}")
    print(f"[*] {'Folder induk/sesi' if dry_run else 'Sesi'}: {path}")
    fallbacks = sorted(set(config["regions"]) & DDG_REGION_FALLBACKS)
    if fallbacks:
        print(f"[!] DuckDuckGo memakai region global untuk {', '.join(fallbacks)}; Bing tetap memakai region pilihan.")
    if dry_run:
        print("[*] Tidak ada request atau file yang dibuat. Jumlah hasil dan durasi belum dapat dipastikan.")


def progress(store: SessionStore, completed: int, total: int, start: float, active: int) -> None:
    stats = store.stats()
    elapsed = time.monotonic() - start
    print(f"[*] Progres {completed}/{total} pekerjaan; aktif {active}; "
          f"{stats['urls']} URL / {stats['domains']} domain / {stats['ips']} IP; "
          f"{stats['requests']} request ({stats['failed_requests']} gagal); "
          f"durasi {elapsed:.1f}s", flush=True)


def run_scan(store: SessionStore) -> str:
    config = store.config
    jobs = deque(store.pending_jobs())
    total = len(config["keywords"]) * len(config["regions"])
    completed = total - len(jobs)
    stop = threading.Event()
    limiter = RateLimiter(config["delay"])
    url_filter = URLFilter(tuple(config["include_domains"]), tuple(config["exclude_domains"]), tuple(config["extensions"]))
    dns_queue = deque(store.domains_needing_dns() if config["dns"] else [])
    search_pool = ThreadPoolExecutor(max_workers=config["workers"], thread_name_prefix="search")
    dns_workers = min(32, max(1, config["workers"] * 2))
    dns_pool = ThreadPoolExecutor(max_workers=dns_workers, thread_name_prefix="dns")
    searches = {}
    resolutions = {}
    interrupted = False
    started = last_progress = time.monotonic()
    try:
        while jobs or searches or dns_queue or resolutions:
            try:
                while jobs and len(searches) < config["workers"] and not stop.is_set():
                    keyword, region = jobs.popleft()
                    language, market = SEARCH_REGIONS[region]
                    future = search_pool.submit(
                        search_keyword, keyword, config["max_results"], config["timeout"],
                        config["delay"], language, market, config["extra_pages"],
                        region=region, limiter=limiter, stop_event=stop, url_filter=url_filter,
                    )
                    searches[future] = (keyword, region)
                while dns_queue and len(resolutions) < dns_workers * 2 and not stop.is_set():
                    domain = dns_queue.popleft()
                    resolutions[dns_pool.submit(resolve_domain, domain, config["timeout"])] = domain
                active = set(searches) | set(resolutions)
                if not active:
                    break
                done, _ = wait(active, timeout=0.5, return_when=FIRST_COMPLETED)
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
                            outcome = SearchResult(records=[], errors=[{"engine": "internal", "message": str(error)}])
                        records = [asdict(row) for row in outcome.records]
                        status = outcome.status
                        new_domains = store.record_job(keyword, region, records, status, outcome.errors,
                                                       outcome.requests, outcome.failed_requests)
                        completed += 1
                        if config["dns"]:
                            dns_queue.extend(new_domains)
                        print(f"[{completed}/{total}] {region}/{keyword}: {status}, "
                              f"{len({row['url'] for row in records})} URL", flush=True)
                        for error in outcome.errors:
                            print(f"[!] {region}/{keyword} [{error.get('engine', '?')}]: "
                                  f"{error.get('message', error)}", file=sys.stderr, flush=True)
                    else:
                        domain = resolutions.pop(future)
                        if future.cancelled():
                            continue
                        try:
                            ips, error = future.result()
                        except Exception as exc:
                            ips, error = [], str(exc)
                        store.record_dns(domain, ips, error)
                        if error:
                            print(f"[!] DNS {domain}: {error}", file=sys.stderr, flush=True)
                if time.monotonic() - last_progress >= 5:
                    progress(store, completed, total, started, len(searches) + len(resolutions))
                    last_progress = time.monotonic()
            except KeyboardInterrupt:
                if interrupted:
                    raise
                interrupted = True
                stop.set()
                print("\n[!] Menghentikan request baru; menyimpan hasil pekerjaan yang masih berjalan...", flush=True)
                for future in set(searches) | set(resolutions):
                    future.cancel()
    finally:
        stop.set()
        search_pool.shutdown(wait=True, cancel_futures=True)
        dns_pool.shutdown(wait=True, cancel_futures=True)
    progress(store, completed, total, started, 0)
    if interrupted:
        return "interrupted"
    stats = store.stats()
    if store.pending_jobs() or stats["jobs_failed"] or stats["jobs_partial"] or stats["dns_failed"]:
        return "failed" if stats["jobs_failed"] == total else "partial"
    return "success"


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    store = None
    try:
        if args.resume:
            validate_resume_args(args)
            store = SessionStore.open(args.resume.resolve(), read_only=args.dry_run)
            config = store.config
            jobs = store.pending_jobs()
            path = store.path
        else:
            config = new_config(args)
            jobs = [(keyword, region) for keyword in config["keywords"] for region in config["regions"]]
            path = (args.output or DEFAULT_OUTPUT_DIR).resolve()
        baseline = args.compare.resolve() if args.compare else (Path(config["compare"]) if config.get("compare") else None)
        if baseline is not None:
            SessionStore.validate_baseline(baseline)
            if args.resume and baseline.resolve() == store.path.resolve():
                raise ValueError("sesi pembanding harus berbeda dari sesi yang dilanjutkan")
        if args.dry_run:
            print_plan(config, jobs, path, dry_run=True)
            if store and config["dns"]:
                print(f"[*] Domain menunggu DNS: {len(store.domains_needing_dns())}")
            return 0
        if store is None:
            store = SessionStore.create(path, config)
        print_plan(config, jobs, store.path, dry_run=False)
        # Regenerate snapshots from committed state before attempting more work.
        store.export()
        try:
            status = run_scan(store)
        except KeyboardInterrupt:
            status = "interrupted"
        store.finish(status)
        if baseline:
            store.compare(baseline)
            print(f"[*] Perbandingan: {store.path / 'comparison.json'}")
        print(f"[+] Status: {status}; hasil: {store.path}")
        if status == "interrupted":
            print(f"[*] Lanjutkan: python3 dork.py --resume \"{store.path}\"")
            return 130
        return 0 if status == "success" else 1
    except (ValueError, KeyError) as error:
        parser.error(str(error))
    except (OSError, RuntimeError, sqlite3.Error) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[!] Dibatalkan.", file=sys.stderr)
        return 130
    finally:
        if store is not None:
            store.close()


if __name__ == "__main__":
    raise SystemExit(main())
