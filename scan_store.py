"""Durable scan sessions and exports, using only Python's standard library."""

from __future__ import annotations

import csv
import ipaddress
import json
import math
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SCHEMA_VERSION = 1
DATABASE_NAME = "scan.sqlite3"
RESULT_FIELDS = (
    "keyword", "region", "engine", "query", "url", "domain", "ips", "found_at"
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2) + "\n"


@contextmanager
def _atomic_output(path: Path):
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    try:
        with temporary.open("x", encoding="utf-8", newline="") as output:
            yield output
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _atomic_text(path: Path, text: str) -> None:
    with _atomic_output(path) as output:
        output.write(text)


def _lines(values: list[str]) -> str:
    return "\n".join(values) + ("\n" if values else "")


def _domain(url: str) -> str:
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    if parsed.scheme not in {"http", "https"} or not hostname:
        raise ValueError(f"URL hasil tidak valid: {url!r}")
    return hostname[4:] if hostname.startswith("www.") else hostname


def _ip_key(value: str) -> tuple[int, int]:
    address = ipaddress.ip_address(value)
    return address.version, int(address)


def _validate_config(config: dict) -> None:
    if not isinstance(config, dict):
        raise ValueError("Konfigurasi sesi harus berupa objek")
    for name in ("keywords", "regions"):
        values = config.get(name)
        if (not isinstance(values, list) or not values
                or any(not isinstance(value, str) or not value.strip() for value in values)
                or len(values) != len(set(values))):
            raise ValueError(f"Konfigurasi {name} harus berupa daftar string unik yang tidak kosong")
    if "max_results" in config and (type(config["max_results"]) is not int
                                     or config["max_results"] < 1):
        raise ValueError("Konfigurasi max_results harus berupa bilangan bulat positif")
    if "dns" in config and type(config["dns"]) is not bool:
        raise ValueError("Konfigurasi dns harus berupa boolean")


class _SessionLock:
    """An OS lock releases automatically even after an interrupted process."""

    def __init__(self, path: Path) -> None:
        self.file = path.open("a+b")
        try:
            if os.name == "nt":
                import msvcrt

                if self.file.seek(0, os.SEEK_END) == 0:
                    self.file.write(b"0")
                    self.file.flush()
                self.file.seek(0)
                msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            self.file.close()
            raise OSError(f"Sesi sedang dipakai proses lain: {path.parent}") from error

    def close(self) -> None:
        if not self.file.closed:
            self.file.close()


class SessionStore:
    """One writer per session; SQLite is the source of truth for all exports."""

    def __init__(self, path: Path, connection: sqlite3.Connection,
                 lock: _SessionLock | None, read_only: bool = False) -> None:
        self.path = path
        self.connection = connection
        self._lock = lock
        self.read_only = read_only
        metadata = dict(connection.execute("SELECT key, value FROM metadata"))
        if metadata.get("schema_version") != str(SCHEMA_VERSION):
            raise ValueError("Versi database sesi tidak didukung")
        self.config = json.loads(metadata["config"])
        _validate_config(self.config)
        self.started_at = metadata["started_at"]
        self._elapsed_base = float(metadata.get("duration_seconds", "0"))
        if not math.isfinite(self._elapsed_base) or self._elapsed_base < 0:
            raise ValueError("Durasi sesi tidak valid")
        self._opened_monotonic = time.monotonic()

    @classmethod
    def create(cls, root: Path, config: dict) -> SessionStore:
        _validate_config(config)
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        while True:
            path = root / f"{stamp}-{secrets.token_hex(3)}"
            try:
                path.mkdir()
                break
            except FileExistsError:
                continue
        lock = _SessionLock(path / ".session.lock")
        connection = sqlite3.connect(path / DATABASE_NAME)
        try:
            connection.executescript("""
                PRAGMA journal_mode=DELETE;
                PRAGMA synchronous=FULL;
                CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE jobs (
                    keyword TEXT NOT NULL, region TEXT NOT NULL, status TEXT NOT NULL,
                    errors TEXT NOT NULL, requests INTEGER NOT NULL,
                    failed_requests INTEGER NOT NULL, attempts INTEGER NOT NULL,
                    updated_at TEXT NOT NULL, PRIMARY KEY (keyword, region)
                );
                CREATE TABLE results (
                    keyword TEXT NOT NULL, region TEXT NOT NULL, engine TEXT NOT NULL,
                    query TEXT NOT NULL, url TEXT NOT NULL, domain TEXT NOT NULL,
                    found_at TEXT NOT NULL,
                    PRIMARY KEY (keyword, region, engine, query, url)
                );
                CREATE INDEX results_url ON results(url);
                CREATE INDEX results_domain ON results(domain);
                CREATE TABLE dns (
                    domain TEXT PRIMARY KEY, error TEXT, updated_at TEXT NOT NULL
                );
                CREATE TABLE domain_ips (
                    domain TEXT NOT NULL, ip TEXT NOT NULL, PRIMARY KEY (domain, ip)
                );
                CREATE INDEX domain_ips_ip ON domain_ips(ip);
            """)
            with connection:
                connection.executemany("INSERT INTO metadata VALUES (?, ?)", [
                    ("schema_version", str(SCHEMA_VERSION)), ("config", _json(config)),
                    ("started_at", _now()), ("status", "running"),
                    ("duration_seconds", "0"),
                ])
            store = cls(path, connection, lock)
            store.export()
            return store
        except Exception:
            connection.close()
            lock.close()
            raise

    @classmethod
    def open(cls, path: Path, read_only: bool = False) -> SessionStore:
        path = Path(path).resolve()
        database = path / DATABASE_NAME
        if not database.is_file():
            raise ValueError(f"Database sesi tidak ditemukan: {database}")
        lock = None if read_only else _SessionLock(path / ".session.lock")
        connection = None
        try:
            connection = sqlite3.connect(database.as_uri() + "?mode=ro" if read_only
                                         else str(database), uri=read_only)
            store = cls(path, connection, lock, read_only)
            if not read_only:
                # Recover exports after a crash between a database commit and a file append.
                store.export()
            return store
        except (sqlite3.Error, KeyError, json.JSONDecodeError) as error:
            if connection is not None:
                connection.close()
            if lock is not None:
                lock.close()
            raise ValueError(f"Database sesi rusak atau tidak valid: {path}") from error
        except Exception:
            if connection is not None:
                connection.close()
            if lock is not None:
                lock.close()
            raise

    @property
    def status(self) -> str:
        return self.connection.execute(
            "SELECT value FROM metadata WHERE key='status'"
        ).fetchone()[0]

    def _writable(self) -> None:
        if self.read_only:
            raise OSError("Sesi dibuka hanya untuk dibaca")

    def _duration(self) -> float:
        if self.read_only:
            return self._elapsed_base
        return self._elapsed_base + time.monotonic() - self._opened_monotonic

    def _checkpoint_duration(self) -> None:
        self.connection.execute(
            "UPDATE metadata SET value=? WHERE key='duration_seconds'",
            (str(self._duration()),),
        )

    def pending_jobs(self) -> list[tuple[str, str]]:
        successful = set(self.connection.execute(
            "SELECT keyword, region FROM jobs WHERE status='success'"
        ))
        return [(keyword, region) for keyword in self.config["keywords"]
                for region in self.config["regions"] if (keyword, region) not in successful]

    def record_job(self, keyword: str, region: str, records: list[dict],
                   status: str, errors: list[dict], requests: int,
                   failed_requests: int) -> list[str]:
        self._writable()
        if status not in {"success", "partial", "failed", "interrupted"}:
            raise ValueError(f"Status pekerjaan tidak valid: {status}")
        if keyword not in self.config["keywords"] or region not in self.config["regions"]:
            raise ValueError("Pekerjaan tidak tercantum dalam konfigurasi sesi")
        if requests < 0 or not 0 <= failed_requests <= requests:
            raise ValueError("Jumlah request tidak valid")
        rows = []
        selected_urls = {row[0] for row in self.connection.execute(
            "SELECT DISTINCT url FROM results WHERE keyword=? AND region=?", (keyword, region)
        )}
        maximum = self.config.get("max_results")
        for record in records:
            if record["keyword"] != keyword or record["region"] != region:
                raise ValueError("Metadata hasil tidak cocok dengan pekerjaan")
            found = datetime.fromisoformat(record["found_at"].replace("Z", "+00:00"))
            if found.tzinfo is None:
                raise ValueError("Waktu hasil harus menyertakan zona waktu")
            domain = _domain(record["url"])
            if record["url"] not in selected_urls:
                if maximum is not None and len(selected_urls) >= maximum:
                    continue
                selected_urls.add(record["url"])
            rows.append((keyword, region, record["engine"], record["query"],
                         record["url"], domain,
                         found.astimezone(timezone.utc).isoformat(timespec="microseconds")))
        new_urls: set[str] = set()
        new_domains: set[str] = set()
        with self.connection:
            for row in rows:
                if not self.connection.execute(
                    "SELECT 1 FROM results WHERE url=? LIMIT 1", (row[4],)
                ).fetchone():
                    new_urls.add(row[4])
                if not self.connection.execute(
                    "SELECT 1 FROM results WHERE domain=? LIMIT 1", (row[5],)
                ).fetchone():
                    new_domains.add(row[5])
                self.connection.execute("""
                    INSERT INTO results VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(keyword, region, engine, query, url) DO UPDATE
                    SET found_at=MIN(results.found_at, excluded.found_at)
                """, row)
            self.connection.execute("""
                INSERT INTO jobs VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                ON CONFLICT(keyword, region) DO UPDATE SET
                    status=excluded.status, errors=excluded.errors,
                    requests=jobs.requests+excluded.requests,
                    failed_requests=jobs.failed_requests+excluded.failed_requests,
                    attempts=jobs.attempts+1, updated_at=excluded.updated_at
            """, (keyword, region, status, _json(errors), requests, failed_requests, _now()))
            self.connection.execute("UPDATE metadata SET value='running' WHERE key='status'")
            self._checkpoint_duration()
        # These writes happen before the caller starts DNS. SQLite already holds the
        # same data if the process stops during either append.
        self._append("urls.txt", sorted(new_urls))
        self._append("domains.txt", sorted(new_domains))
        return sorted(new_domains)

    def _append(self, name: str, values: list[str]) -> None:
        if values:
            with (self.path / name).open("a", encoding="utf-8") as output:
                output.write(_lines(values))
                output.flush()
                os.fsync(output.fileno())

    def domains_needing_dns(self) -> list[str]:
        return [row[0] for row in self.connection.execute("""
            SELECT DISTINCT results.domain FROM results LEFT JOIN dns
            ON results.domain=dns.domain
            WHERE dns.domain IS NULL OR dns.error IS NOT NULL
            ORDER BY results.domain
        """)]

    def all_domains(self) -> list[str]:
        return [row[0] for row in self.connection.execute(
            "SELECT DISTINCT domain FROM results ORDER BY domain"
        )]

    def record_dns(self, domain: str, ips: list[str], error: str | None) -> None:
        self._writable()
        if not self.connection.execute(
            "SELECT 1 FROM results WHERE domain=? LIMIT 1", (domain,)
        ).fetchone():
            raise ValueError(f"Domain tidak tercantum dalam hasil: {domain}")
        ips = sorted({str(ipaddress.ip_address(ip)) for ip in ips}, key=_ip_key)
        old_ips = {row[0] for row in self.connection.execute(
            "SELECT ip FROM domain_ips WHERE domain=?", (domain,)
        )}
        new_ips: list[str] = []
        with self.connection:
            for ip in ips:
                if not self.connection.execute(
                    "SELECT 1 FROM domain_ips WHERE ip=? LIMIT 1", (ip,)
                ).fetchone():
                    new_ips.append(ip)
            self.connection.execute("DELETE FROM domain_ips WHERE domain=?", (domain,))
            self.connection.executemany("INSERT INTO domain_ips VALUES (?, ?)",
                                        [(domain, ip) for ip in ips])
            self.connection.execute("""
                INSERT INTO dns VALUES (?, ?, ?) ON CONFLICT(domain) DO UPDATE
                SET error=excluded.error, updated_at=excluded.updated_at
            """, (domain, error, _now()))
            self._checkpoint_duration()
        if old_ips - set(ips):
            self._export_dns_text()
        else:
            self._append("ips.txt", new_ips)
            self._append("domain_ip.txt", [f"{domain} -> {ip}" for ip in ips
                                           if ip not in old_ips])

    def stats(self) -> dict:
        counts = dict(self.connection.execute("SELECT status, COUNT(*) FROM jobs GROUP BY status"))
        requests, failed = self.connection.execute(
            "SELECT COALESCE(SUM(requests),0), COALESCE(SUM(failed_requests),0) FROM jobs"
        ).fetchone()
        scalar = lambda sql: self.connection.execute(sql).fetchone()[0]
        return {
            "urls": scalar("SELECT COUNT(DISTINCT url) FROM results"),
            "domains": scalar("SELECT COUNT(DISTINCT domain) FROM results"),
            "ips": scalar("SELECT COUNT(DISTINCT ip) FROM domain_ips"),
            "jobs_success": counts.get("success", 0),
            "jobs_partial": counts.get("partial", 0),
            "jobs_failed": counts.get("failed", 0),
            "jobs_interrupted": counts.get("interrupted", 0),
            "completed_jobs": sum(counts.values()),
            "total_jobs": len(self.config["keywords"]) * len(self.config["regions"]),
            "requests": requests, "failed_requests": failed,
            "dns_failed": scalar("SELECT COUNT(*) FROM dns WHERE error IS NOT NULL"),
        }

    def _export_dns_text(self) -> None:
        ips = sorted([row[0] for row in self.connection.execute(
            "SELECT DISTINCT ip FROM domain_ips")], key=_ip_key)
        pairs = [f"{domain} -> {ip}" for domain, ip in self.connection.execute(
            "SELECT domain, ip FROM domain_ips ORDER BY domain, ip")]
        _atomic_text(self.path / "ips.txt", _lines(ips))
        _atomic_text(self.path / "domain_ip.txt", _lines(pairs))

    def export(self) -> None:
        self._writable()
        with self.connection:
            self._checkpoint_duration()
        urls = [row[0] for row in self.connection.execute("SELECT DISTINCT url FROM results ORDER BY url")]
        domains = [row[0] for row in self.connection.execute("SELECT DISTINCT domain FROM results ORDER BY domain")]
        _atomic_text(self.path / "urls.txt", _lines(urls))
        _atomic_text(self.path / "domains.txt", _lines(domains))
        self._export_dns_text()
        addresses: dict[str, list[str]] = {}
        for domain, ip in self.connection.execute("SELECT domain, ip FROM domain_ips"):
            addresses.setdefault(domain, []).append(ip)
        for values in addresses.values():
            values.sort(key=_ip_key)
        # Stream provenance rows instead of building two complete report copies in RAM.
        with (_atomic_output(self.path / "results.csv") as csv_output,
              _atomic_output(self.path / "results.jsonl") as json_output):
            writer = csv.DictWriter(csv_output, fieldnames=RESULT_FIELDS)
            writer.writeheader()
            for row in self.connection.execute("""
                SELECT keyword,region,engine,query,url,domain,found_at FROM results
                ORDER BY keyword,region,engine,query,url
            """):
                record = dict(zip((name for name in RESULT_FIELDS if name != "ips"), row))
                record["ips"] = addresses.get(record["domain"], [])
                json_output.write(json.dumps(record, ensure_ascii=False) + "\n")
                writer.writerow({**record, "ips": ";".join(record["ips"])})
        jobs_errors = [{"keyword": keyword, "region": region, "status": status,
                        "errors": json.loads(errors)}
                       for keyword, region, status, errors in self.connection.execute(
                           "SELECT keyword,region,status,errors FROM jobs ORDER BY keyword,region")
                       if json.loads(errors)]
        dns_errors = [{"domain": domain, "error": error} for domain, error in self.connection.execute(
            "SELECT domain,error FROM dns WHERE error IS NOT NULL ORDER BY domain")]
        _atomic_text(self.path / "errors.json", _json({"jobs": jobs_errors, "dns": dns_errors}))
        unresolved = len(self.domains_needing_dns())
        dns_enabled = self.config.get("dns", True)
        summary = {"schema_version": SCHEMA_VERSION, "session": str(self.path.resolve()),
                   "started_at": self.started_at, "status": self.status,
                   "duration_seconds": round(self._duration(), 3), **self.stats(),
                   "pending_jobs": len(self.pending_jobs()),
                   "dns_pending": unresolved if dns_enabled else 0,
                   "dns_skipped": unresolved if not dns_enabled else 0,
                   "config": self.config}
        _atomic_text(self.path / "summary.json", _json(summary))
        _atomic_text(self.path / "config.json", _json(self.config))

    def finish(self, status: str) -> None:
        self._writable()
        if status not in {"success", "partial", "failed", "interrupted"}:
            raise ValueError(f"Status sesi tidak valid: {status}")
        with self.connection:
            self.connection.execute("UPDATE metadata SET value=? WHERE key='status'", (status,))
            self._checkpoint_duration()
        self.export()

    @staticmethod
    def _baseline(previous: Path) -> tuple[set[str], dict[str, set[str]], str]:
        previous = Path(previous).resolve()
        if not previous.is_dir():
            raise ValueError(f"Folder pembanding tidak ditemukan: {previous}")
        if (previous / DATABASE_NAME).is_file():
            store = SessionStore.open(previous, read_only=True)
            try:
                domains = {row[0] for row in store.connection.execute("SELECT DISTINCT domain FROM results")}
                addresses: dict[str, set[str]] = {}
                for domain, ip in store.connection.execute("SELECT domain,ip FROM domain_ips"):
                    addresses.setdefault(domain, set()).add(ip)
                return domains, addresses, store.status
            finally:
                store.close()
        if not (previous / "domains.txt").is_file():
            raise ValueError("Folder pembanding harus berisi scan.sqlite3 atau domains.txt")
        domains = {line.strip().lower() for line in (previous / "domains.txt").read_text(encoding="utf-8-sig").splitlines()
                   if line.strip()}
        addresses = {}
        mapping = previous / "domain_ip.txt"
        if mapping.is_file():
            for line in mapping.read_text(encoding="utf-8-sig").splitlines():
                if not line.strip():
                    continue
                if " -> " not in line:
                    raise ValueError(f"Pemetaan IP pembanding tidak valid: {line!r}")
                domain, ip = line.split(" -> ", 1)
                domain = domain.strip().lower()
                try:
                    ip = str(ipaddress.ip_address(ip.strip()))
                except ValueError as error:
                    raise ValueError(f"Alamat IP pembanding tidak valid: {line!r}") from error
                domains.add(domain)
                addresses.setdefault(domain, set()).add(ip)
        return domains, addresses, "unknown"

    @staticmethod
    def validate_baseline(previous: Path) -> None:
        SessionStore._baseline(previous)

    def compare(self, previous: Path) -> dict:
        self._writable()
        if Path(previous).resolve() == self.path.resolve():
            raise ValueError("Sesi tidak dapat dibandingkan dengan dirinya sendiri")
        old_domains, old_addresses, old_status = self._baseline(previous)
        domains = {row[0] for row in self.connection.execute("SELECT DISTINCT domain FROM results")}
        addresses: dict[str, set[str]] = {}
        for domain, ip in self.connection.execute("SELECT domain,ip FROM domain_ips"):
            addresses.setdefault(domain, set()).add(ip)
        successful_dns = {row[0] for row in self.connection.execute("SELECT domain FROM dns WHERE error IS NULL")}
        returning = domains & old_domains
        # A failed DNS lookup is not evidence that a previously seen IP disappeared.
        comparable = returning & successful_dns & old_addresses.keys()
        changed = [{"domain": domain,
                    "previous_ips": sorted(old_addresses[domain], key=_ip_key),
                    "current_ips": sorted(addresses.get(domain, set()), key=_ip_key)}
                   for domain in sorted(comparable)
                   if old_addresses[domain] != addresses.get(domain, set())]
        report = {
            "previous_session": str(Path(previous).resolve()),
            "current_session": str(self.path.resolve()),
            "previous_status": old_status, "current_status": self.status,
            "new_domains": sorted(domains - old_domains),
            "returning_domains": sorted(returning),
            "missing_domains": sorted(old_domains - domains), "changed_ips": changed,
            "ip_comparison_skipped": sorted(returning - comparable),
            "missing_domains_meaning": "Tidak ditemukan pada scan ini; bukan bukti domain offline.",
        }
        _atomic_text(self.path / "comparison.json", _json(report))
        for name in ("new_domains", "returning_domains", "missing_domains"):
            _atomic_text(self.path / f"{name}.txt", _lines(report[name]))
        _atomic_text(self.path / "changed_ips.json", _json(changed))
        return report

    def close(self) -> None:
        self.connection.close()
        if self._lock is not None:
            self._lock.close()

    def __enter__(self) -> SessionStore:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
