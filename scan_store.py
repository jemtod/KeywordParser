"""Durable search-page checkpoints, hostname DNS, and atomic session exports."""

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

SCHEMA_VERSION = 2
DATABASE_NAME = "scan.sqlite3"
RESULT_FIELDS = ("keyword", "region", "engine", "query", "url", "domain", "hostname", "ips", "found_at")
JOB_STATUSES = {"success", "partial", "failed", "interrupted", "paused"}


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


def _hostname(url: str) -> str:
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme not in {"http", "https"} or not hostname:
        raise ValueError(f"Invalid result URL: {url!r}")
    return hostname.encode("idna").decode("ascii")


def _domain(url: str) -> str:
    hostname = _hostname(url)
    return hostname[4:] if hostname.startswith("www.") else hostname


def _ip_key(value: str) -> tuple[int, int]:
    address = ipaddress.ip_address(value)
    return address.version, int(address)


def _effective_config(config: dict) -> dict:
    if not isinstance(config, dict):
        raise ValueError("Session configuration must be an object")
    defaults = {"engines": ["bing", "duckduckgo"], "lang": "id", "ipv6": False,
                "request_budget": None, "max_duration": None}
    return {**defaults, **config}


def _validate_config(config: dict) -> None:
    if not isinstance(config, dict):
        raise ValueError("Session configuration must be an object")
    for name in ("keywords", "regions"):
        values = config.get(name)
        if (not isinstance(values, list) or not values
                or any(not isinstance(value, str) or not value.strip() for value in values)
                or len(values) != len(set(values))):
            raise ValueError(f"Configuration {name} must contain unique nonempty strings")
    for name in ("max_results", "timeout", "workers", "request_budget"):
        if config.get(name) is not None and (type(config[name]) is not int or config[name] < 1):
            raise ValueError(f"Configuration {name} must be a positive integer")
    if "extra_pages" in config and (type(config["extra_pages"]) is not int or config["extra_pages"] < 0):
        raise ValueError("Configuration extra_pages must be a nonnegative integer")
    for name, minimum in (("delay", 0), ("max_duration", 0)):
        if config.get(name) is not None:
            value = config[name]
            if (type(value) not in (int, float) or not math.isfinite(value)
                    or value < minimum or (name == "max_duration" and value == 0)):
                raise ValueError(f"Configuration {name} must be finite and {'positive' if name == 'max_duration' else 'nonnegative'}")
    for name in ("dns", "ipv6"):
        if name in config and type(config[name]) is not bool:
            raise ValueError(f"Configuration {name} must be a boolean")
    engines = config.get("engines", ["bing", "duckduckgo"])
    if (not isinstance(engines, list) or not engines or any(x not in ("bing", "duckduckgo") for x in engines)
            or len(engines) != len(set(engines))):
        raise ValueError("Configuration engines must contain bing and/or duckduckgo without duplicates")
    if config.get("lang", "id") not in {"en", "id"}:
        raise ValueError("Unsupported CLI language")


class _SessionLock:
    """The OS releases the single-writer lock even if the process is killed."""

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
            raise OSError(f"Session is already in use: {path.parent}") from error

    def close(self) -> None:
        if not self.file.closed:
            self.file.close()


PAGE_SCHEMA = """CREATE TABLE pages (
    keyword TEXT NOT NULL, region TEXT NOT NULL, engine TEXT NOT NULL,
    query TEXT NOT NULL, page INTEGER NOT NULL, status TEXT NOT NULL,
    errors TEXT NOT NULL, requests INTEGER NOT NULL, failed_requests INTEGER NOT NULL,
    attempts INTEGER NOT NULL, updated_at TEXT NOT NULL,
    PRIMARY KEY(keyword,region,engine,query,page))"""


class SessionStore:
    """SQLite is authoritative; text and structured files are recoverable snapshots."""

    def __init__(self, path: Path, connection: sqlite3.Connection,
                 lock: _SessionLock | None, read_only: bool = False) -> None:
        self.path, self.connection, self._lock, self.read_only = path, connection, lock, read_only
        metadata = dict(connection.execute("SELECT key,value FROM metadata"))
        version = metadata.get("schema_version")
        if version not in {"1", str(SCHEMA_VERSION)}:
            raise ValueError("Unsupported session database version")
        self.legacy = version == "1"
        self.config = _effective_config(json.loads(metadata["config"]))
        _validate_config(self.config)
        self.started_at = metadata["started_at"]
        self._elapsed_base = float(metadata.get("duration_seconds", "0"))
        if not math.isfinite(self._elapsed_base) or self._elapsed_base < 0:
            raise ValueError("Invalid session duration")
        self._opened_monotonic = time.monotonic()
        if self.legacy and not read_only:
            self._migrate()

    @classmethod
    def create(cls, root: Path, config: dict) -> SessionStore:
        config = _effective_config(config)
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
                CREATE TABLE metadata (key TEXT PRIMARY KEY,value TEXT NOT NULL);
                CREATE TABLE jobs (
                    keyword TEXT NOT NULL,region TEXT NOT NULL,status TEXT NOT NULL,
                    errors TEXT NOT NULL,requests INTEGER NOT NULL,failed_requests INTEGER NOT NULL,
                    attempts INTEGER NOT NULL,updated_at TEXT NOT NULL,PRIMARY KEY(keyword,region));
                CREATE TABLE results (
                    keyword TEXT NOT NULL,region TEXT NOT NULL,engine TEXT NOT NULL,
                    query TEXT NOT NULL,url TEXT NOT NULL,domain TEXT NOT NULL,found_at TEXT NOT NULL,
                    hostname TEXT NOT NULL,PRIMARY KEY(keyword,region,engine,query,url));
                CREATE INDEX results_url ON results(url);
                CREATE INDEX results_domain ON results(domain);
                CREATE INDEX results_hostname ON results(hostname);
                CREATE TABLE dns (hostname TEXT PRIMARY KEY,error TEXT,updated_at TEXT NOT NULL);
                CREATE TABLE host_ips (hostname TEXT NOT NULL,ip TEXT NOT NULL,PRIMARY KEY(hostname,ip));
                CREATE INDEX host_ips_ip ON host_ips(ip);
            """)
            connection.execute(PAGE_SCHEMA)
            with connection:
                connection.executemany("INSERT INTO metadata VALUES (?,?)", [
                    ("schema_version", str(SCHEMA_VERSION)), ("config", _json(config)),
                    ("started_at", _now()), ("status", "running"), ("duration_seconds", "0"),
                    ("stop_reason", ""),
                ])
            store = cls(path, connection, lock)
            store.export()
            return store
        except BaseException:
            connection.close()
            lock.close()
            raise

    @classmethod
    def open(cls, path: Path, read_only: bool = False) -> SessionStore:
        path = Path(path).resolve()
        database = path / DATABASE_NAME
        if not database.is_file():
            raise ValueError(f"Session database not found: {database}")
        lock = None if read_only else _SessionLock(path / ".session.lock")
        connection = None
        try:
            connection = sqlite3.connect(database.as_uri() + "?mode=ro" if read_only else str(database), uri=read_only)
            store = cls(path, connection, lock, read_only)
            if not read_only:
                store.export()
            return store
        except BaseException as error:
            if connection is not None:
                connection.close()
            if lock is not None:
                lock.close()
            if isinstance(error, (sqlite3.Error, KeyError, json.JSONDecodeError)):
                raise ValueError(f"Invalid or damaged session database: {path}") from error
            raise

    def _migrate(self) -> None:
        """Migrate v1 atomically; apex DNS is never attributed to a www hostname."""
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            self.connection.execute("ALTER TABLE results ADD COLUMN hostname TEXT NOT NULL DEFAULT ''")
            rows = list(self.connection.execute("SELECT rowid,url FROM results"))
            self.connection.executemany("UPDATE results SET hostname=? WHERE rowid=?",
                                        [(_hostname(url), rowid) for rowid, url in rows])
            self.connection.execute("CREATE INDEX results_hostname ON results(hostname)")
            self.connection.execute("ALTER TABLE dns RENAME TO legacy_dns")
            self.connection.execute("ALTER TABLE domain_ips RENAME TO legacy_domain_ips")
            self.connection.execute("CREATE TABLE dns (hostname TEXT PRIMARY KEY,error TEXT,updated_at TEXT NOT NULL)")
            self.connection.execute("CREATE TABLE host_ips (hostname TEXT NOT NULL,ip TEXT NOT NULL,PRIMARY KEY(hostname,ip))")
            self.connection.execute("CREATE INDEX host_ips_ip ON host_ips(ip)")
            self.connection.execute("""INSERT INTO dns SELECT domain,error,updated_at FROM legacy_dns
                WHERE domain IN (SELECT hostname FROM results)""")
            self.connection.execute("""INSERT INTO host_ips SELECT domain,ip FROM legacy_domain_ips
                WHERE domain IN (SELECT hostname FROM results)""")
            self.connection.execute("DROP TABLE legacy_dns")
            self.connection.execute("DROP TABLE legacy_domain_ips")
            self.connection.execute(PAGE_SCHEMA)
            self.connection.execute("UPDATE metadata SET value=? WHERE key='schema_version'", (str(SCHEMA_VERSION),))
            self.connection.execute("UPDATE metadata SET value=? WHERE key='config'", (_json(self.config),))
            self.connection.execute("INSERT OR IGNORE INTO metadata VALUES ('stop_reason','')")
            self.connection.commit()
        except BaseException:
            self.connection.rollback()
            raise
        self.legacy = False

    @property
    def status(self) -> str:
        return self.connection.execute("SELECT value FROM metadata WHERE key='status'").fetchone()[0]

    @property
    def stop_reason(self) -> str | None:
        row = self.connection.execute("SELECT value FROM metadata WHERE key='stop_reason'").fetchone()
        return row[0] or None if row else None

    def _writable(self) -> None:
        if self.read_only:
            raise OSError("Session is open for reading only")

    def _duration(self) -> float:
        return self._elapsed_base if self.read_only else self._elapsed_base + time.monotonic() - self._opened_monotonic

    def _checkpoint_duration(self) -> None:
        self.connection.execute("UPDATE metadata SET value=? WHERE key='duration_seconds'", (str(self._duration()),))

    def pending_jobs(self) -> list[tuple[str, str]]:
        successful = set(self.connection.execute("SELECT keyword,region FROM jobs WHERE status='success'"))
        return [(keyword, region) for keyword in self.config["keywords"]
                for region in self.config["regions"] if (keyword, region) not in successful]

    def successful_pages(self, keyword: str, region: str) -> set[tuple[str, str, int]]:
        if self.legacy:
            return set()
        return set(self.connection.execute("SELECT engine,query,page FROM pages WHERE keyword=? AND region=? AND status='success'", (keyword, region)))

    def _planned_pages(self, keyword: str) -> set[tuple[str, str, int]]:
        from keyword_search import search_queries
        pages = (self.config.get("max_results", 100) + 9) // 10 + self.config.get("extra_pages", 10)
        return {(engine, query, page) for engine in self.config["engines"]
                for query in search_queries(keyword) for page in range(1, pages + 1)}

    def remaining_request_count(self) -> int:
        return sum(len(self._planned_pages(keyword) - self.successful_pages(keyword, region))
                   for keyword, region in self.pending_jobs())

    def _validate_job(self, keyword: str, region: str, status: str, requests: int, failed: int) -> None:
        self._writable()
        if status not in JOB_STATUSES:
            raise ValueError(f"Invalid job status: {status}")
        if keyword not in self.config["keywords"] or region not in self.config["regions"]:
            raise ValueError("Job is not included in the session configuration")
        if type(requests) is not int or type(failed) is not int or requests < 0 or not 0 <= failed <= requests:
            raise ValueError("Invalid request counts")

    def _prepare_rows(self, keyword: str, region: str, records: list[dict]) -> list[tuple]:
        selected = {row[0] for row in self.connection.execute("SELECT DISTINCT url FROM results WHERE keyword=? AND region=?", (keyword, region))}
        maximum = self.config.get("max_results")
        rows = []
        for record in records:
            if record["keyword"] != keyword or record["region"] != region:
                raise ValueError("Result metadata does not match its job")
            found = datetime.fromisoformat(record["found_at"].replace("Z", "+00:00"))
            if found.tzinfo is None:
                raise ValueError("Result time must include a timezone")
            hostname = _hostname(record["url"])
            if record["url"] not in selected:
                if maximum is not None and len(selected) >= maximum:
                    continue
                selected.add(record["url"])
            rows.append((keyword, region, record["engine"], record["query"], record["url"],
                         _domain(record["url"]), found.astimezone(timezone.utc).isoformat(timespec="microseconds"), hostname))
        return rows

    def _insert_rows(self, rows: list[tuple]) -> tuple[set[str], set[str], set[str]]:
        new_urls, new_domains, new_hosts = set(), set(), set()
        for row in rows:
            for column, value, target in (("url", row[4], new_urls), ("domain", row[5], new_domains), ("hostname", row[7], new_hosts)):
                if not self.connection.execute(f"SELECT 1 FROM results WHERE {column}=? LIMIT 1", (value,)).fetchone():
                    target.add(value)
            self.connection.execute("""INSERT INTO results(keyword,region,engine,query,url,domain,found_at,hostname)
                VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(keyword,region,engine,query,url) DO UPDATE
                SET found_at=MIN(results.found_at,excluded.found_at)""", row)
        return new_urls, new_domains, new_hosts

    def _upsert_job(self, keyword: str, region: str, status: str, errors: list[dict], requests: int, failed: int, attempts: int = 0) -> None:
        self.connection.execute("""INSERT INTO jobs VALUES (?,?,?,?,?,?,?,?)
            ON CONFLICT(keyword,region) DO UPDATE SET status=excluded.status,errors=excluded.errors,
            requests=jobs.requests+excluded.requests,failed_requests=jobs.failed_requests+excluded.failed_requests,
            attempts=jobs.attempts+excluded.attempts,updated_at=excluded.updated_at""",
            (keyword, region, status, _json(errors), requests, failed, attempts, _now()))
        self.connection.execute("UPDATE metadata SET value='running' WHERE key='status'")
        self._checkpoint_duration()

    def _append_results(self, fresh: tuple[set[str], set[str], set[str]]) -> list[str]:
        for name, values in zip(("urls.txt", "domains.txt", "hostnames.txt"), fresh):
            self._append(name, sorted(values))
        return sorted(fresh[2])

    def record_job(self, keyword: str, region: str, records: list[dict], status: str,
                   errors: list[dict], requests: int, failed_requests: int) -> list[str]:
        """Compatibility entry point for whole-job results without page events."""
        self._validate_job(keyword, region, status, requests, failed_requests)
        rows = self._prepare_rows(keyword, region, records)
        with self.connection:
            fresh = self._insert_rows(rows)
            self._upsert_job(keyword, region, status, errors, requests, failed_requests, 1)
        return self._append_results(fresh)

    def record_page(self, keyword: str, region: str, engine: str, query: str, page: int,
                    records: list[dict], status: str, errors: list[dict],
                    requests: int, failed_requests: int) -> list[str]:
        self._validate_job(keyword, region, status, requests, failed_requests)
        if (engine, query, page) not in self._planned_pages(keyword):
            raise ValueError("Page is not part of this job's request plan")
        if any(row["engine"] != engine or row["query"] != query for row in records):
            raise ValueError("Result provenance does not match its page")
        rows = self._prepare_rows(keyword, region, records)
        with self.connection:
            fresh = self._insert_rows(rows)
            self.connection.execute("""INSERT INTO pages VALUES (?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(keyword,region,engine,query,page) DO UPDATE SET
                status=excluded.status,errors=excluded.errors,requests=pages.requests+excluded.requests,
                failed_requests=pages.failed_requests+excluded.failed_requests,
                attempts=pages.attempts+1,updated_at=excluded.updated_at""",
                (keyword, region, engine, query, page, status, _json(errors), requests, failed_requests, 1, _now()))
            self._upsert_job(keyword, region, "partial", [], requests, failed_requests)
        return self._append_results(fresh)

    def finish_job(self, keyword: str, region: str, status: str, errors: list[dict] | None = None) -> str:
        self._validate_job(keyword, region, status, 0, 0)
        successful = self.successful_pages(keyword, region)
        missing = self._planned_pages(keyword) - successful
        page_errors = []
        for row in self.connection.execute("SELECT errors FROM pages WHERE keyword=? AND region=? AND status!='success' ORDER BY engine,query,page", (keyword, region)):
            page_errors.extend(json.loads(row[0]))
        if not missing:
            status, page_errors = "success", []
        elif status not in {"paused", "interrupted"}:
            has_results = self.connection.execute("SELECT 1 FROM results WHERE keyword=? AND region=? LIMIT 1", (keyword, region)).fetchone()
            status = "partial" if successful or has_results else "failed"
        # Avoid adding the same page errors again from SearchResult's aggregate.
        for error in errors or []:
            if error not in page_errors and missing:
                page_errors.append(error)
        with self.connection:
            self._upsert_job(keyword, region, status, page_errors, 0, 0, 1)
        return status

    def _append(self, name: str, values: list[str]) -> None:
        if values:
            with (self.path / name).open("a", encoding="utf-8") as output:
                output.write(_lines(values))
                output.flush()
                os.fsync(output.fileno())

    def all_domains(self) -> list[str]:
        return [row[0] for row in self.connection.execute("SELECT DISTINCT domain FROM results ORDER BY domain")]

    def all_hostnames(self) -> list[str]:
        if self.legacy:
            return sorted({_hostname(row[0]) for row in self.connection.execute("SELECT DISTINCT url FROM results")})
        return [row[0] for row in self.connection.execute("SELECT DISTINCT hostname FROM results ORDER BY hostname")]

    def _dns_state(self) -> dict[str, str | None]:
        column = "domain" if self.legacy else "hostname"
        hosts = set(self.all_hostnames()) if self.legacy else None
        return {host: error for host, error in self.connection.execute(f"SELECT {column},error FROM dns")
                if hosts is None or host in hosts}

    def hostnames_needing_dns(self) -> list[str]:
        state = self._dns_state()
        return [host for host in self.all_hostnames() if host not in state or state[host] is not None]

    def domains_needing_dns(self) -> list[str]:
        """Compatibility alias; DNS is now keyed by the actual hostname."""
        return self.hostnames_needing_dns()

    def _addresses(self) -> dict[str, list[str]]:
        table, column = ("domain_ips", "domain") if self.legacy else ("host_ips", "hostname")
        hosts = set(self.all_hostnames()) if self.legacy else None
        result: dict[str, list[str]] = {}
        for host, ip in self.connection.execute(f"SELECT {column},ip FROM {table}"):
            if hosts is None or host in hosts:
                result.setdefault(host, []).append(ip)
        for values in result.values():
            values.sort(key=_ip_key)
        return result

    def _domain_addresses(self) -> dict[str, set[str]]:
        addresses = self._addresses()
        result: dict[str, set[str]] = {}
        for row in self._result_records():
            result.setdefault(row["domain"], set()).update(addresses.get(row["hostname"], []))
        return {domain: values for domain, values in result.items() if values}

    def record_dns(self, hostname: str, ips: list[str], error: str | None) -> None:
        self._writable()
        if not self.connection.execute("SELECT 1 FROM results WHERE hostname=? LIMIT 1", (hostname,)).fetchone():
            raise ValueError(f"Hostname is not included in the results: {hostname}")
        ips = sorted({str(ipaddress.ip_address(ip)) for ip in ips}, key=_ip_key)
        old_ips = {row[0] for row in self.connection.execute("SELECT ip FROM host_ips WHERE hostname=?", (hostname,))}
        domain = self.connection.execute("SELECT domain FROM results WHERE hostname=? LIMIT 1", (hostname,)).fetchone()[0]
        new_ips, new_domain_ips = [], []
        with self.connection:
            for ip in ips:
                if not self.connection.execute("SELECT 1 FROM host_ips WHERE ip=? LIMIT 1", (ip,)).fetchone():
                    new_ips.append(ip)
                if not self.connection.execute("SELECT 1 FROM results r JOIN host_ips h ON r.hostname=h.hostname WHERE r.domain=? AND h.ip=? LIMIT 1", (domain, ip)).fetchone():
                    new_domain_ips.append(ip)
            self.connection.execute("DELETE FROM host_ips WHERE hostname=?", (hostname,))
            self.connection.executemany("INSERT INTO host_ips VALUES (?,?)", [(hostname, ip) for ip in ips])
            self.connection.execute("""INSERT INTO dns VALUES (?,?,?) ON CONFLICT(hostname) DO UPDATE
                SET error=excluded.error,updated_at=excluded.updated_at""", (hostname, error, _now()))
            self._checkpoint_duration()
        if old_ips - set(ips):
            self._export_dns_text()
        else:
            self._append("ips.txt", new_ips)
            self._append("hostname_ip.txt", [f"{hostname} -> {ip}" for ip in ips if ip not in old_ips])
            self._append("domain_ip.txt", [f"{domain} -> {ip}" for ip in new_domain_ips])

    def stats(self) -> dict:
        counts = dict(self.connection.execute("SELECT status,COUNT(*) FROM jobs GROUP BY status"))
        requests, failed = self.connection.execute("SELECT COALESCE(SUM(requests),0),COALESCE(SUM(failed_requests),0) FROM jobs").fetchone()
        return {
            "urls": self.connection.execute("SELECT COUNT(DISTINCT url) FROM results").fetchone()[0],
            "domains": len(self.all_domains()), "hostnames": len(self.all_hostnames()),
            "ips": len({ip for ips in self._addresses().values() for ip in ips}),
            **{f"jobs_{status}": counts.get(status, 0) for status in JOB_STATUSES},
            "completed_jobs": sum(counts.values()),
            "total_jobs": len(self.config["keywords"]) * len(self.config["regions"]),
            "requests": requests, "failed_requests": failed,
            "dns_failed": sum(error is not None for error in self._dns_state().values()),
        }

    def _export_dns_text(self) -> None:
        addresses = self._addresses()
        _atomic_text(self.path / "ips.txt", _lines(sorted({ip for values in addresses.values() for ip in values}, key=_ip_key)))
        _atomic_text(self.path / "hostname_ip.txt", _lines([f"{host} -> {ip}" for host in sorted(addresses) for ip in addresses[host]]))
        domains = self._domain_addresses()
        _atomic_text(self.path / "domain_ip.txt", _lines([f"{domain} -> {ip}" for domain in sorted(domains) for ip in sorted(domains[domain], key=_ip_key)]))

    def _result_records(self):
        columns = "keyword,region,engine,query,url,domain,found_at" + ("" if self.legacy else ",hostname")
        for values in self.connection.execute(f"SELECT {columns} FROM results ORDER BY keyword,region,engine,query,url"):
            row = dict(zip(columns.split(","), values))
            if self.legacy:
                row["hostname"] = _hostname(row["url"])
            yield row

    def export(self) -> None:
        self._writable()
        with self.connection:
            self._checkpoint_duration()
        _atomic_text(self.path / "urls.txt", _lines([row[0] for row in self.connection.execute("SELECT DISTINCT url FROM results ORDER BY url")]))
        _atomic_text(self.path / "domains.txt", _lines(self.all_domains()))
        _atomic_text(self.path / "hostnames.txt", _lines(self.all_hostnames()))
        self._export_dns_text()
        addresses = self._addresses()
        with (_atomic_output(self.path / "results.csv") as csv_output,
              _atomic_output(self.path / "results.jsonl") as json_output):
            writer = csv.DictWriter(csv_output, fieldnames=RESULT_FIELDS)
            writer.writeheader()
            for record in self._result_records():
                record["ips"] = addresses.get(record["hostname"], [])
                json_output.write(json.dumps(record, ensure_ascii=False) + "\n")
                writer.writerow({**record, "ips": ";".join(record["ips"])})
        errors = [{"keyword": keyword, "region": region, "status": status, "errors": json.loads(value)}
                  for keyword, region, status, value in self.connection.execute("SELECT keyword,region,status,errors FROM jobs ORDER BY keyword,region") if json.loads(value)]
        dns_errors = [{"hostname": host, "error": error} for host, error in sorted(self._dns_state().items()) if error is not None]
        page_errors = [{"keyword": keyword, "region": region, "engine": engine, "query": query,
                        "page": page, "status": status, "errors": json.loads(value)}
                       for keyword, region, engine, query, page, status, value in self.connection.execute("SELECT keyword,region,engine,query,page,status,errors FROM pages WHERE status!='success' ORDER BY keyword,region,engine,query,page")]
        _atomic_text(self.path / "errors.json", _json({"jobs": errors, "pages": page_errors, "dns": dns_errors}))
        unresolved = len(self.hostnames_needing_dns())
        dns_enabled = self.config.get("dns", True)
        summary = {"schema_version": SCHEMA_VERSION, "session": str(self.path.resolve()),
                   "started_at": self.started_at, "status": self.status, "stop_reason": self.stop_reason,
                   "duration_seconds": round(self._duration(), 3), **self.stats(),
                   "pending_jobs": len(self.pending_jobs()), "remaining_requests": self.remaining_request_count(),
                   "dns_pending": unresolved if dns_enabled else 0,
                   "dns_skipped": unresolved if not dns_enabled else 0, "config": self.config}
        _atomic_text(self.path / "summary.json", _json(summary))
        _atomic_text(self.path / "config.json", _json(self.config))

    def finish(self, status: str, stop_reason: str | None = None) -> None:
        self._writable()
        if status not in JOB_STATUSES:
            raise ValueError(f"Invalid session status: {status}")
        with self.connection:
            self.connection.execute("UPDATE metadata SET value=? WHERE key='status'", (status,))
            self.connection.execute("INSERT INTO metadata VALUES ('stop_reason',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (stop_reason or "",))
            self._checkpoint_duration()
        self.export()

    def _complete_dns_domains(self) -> set[str]:
        state = self._dns_state()
        domain_hosts: dict[str, set[str]] = {}
        for row in self._result_records():
            domain_hosts.setdefault(row["domain"], set()).add(row["hostname"])
        return {domain for domain, hosts in domain_hosts.items() if all(host in state and state[host] is None for host in hosts)}

    @staticmethod
    def _baseline(previous: Path) -> tuple[set[str], dict[str, set[str]], str, set[str]]:
        previous = Path(previous).resolve()
        if not previous.is_dir():
            raise ValueError(f"Comparison folder not found: {previous}")
        if (previous / DATABASE_NAME).is_file():
            with SessionStore.open(previous, read_only=True) as store:
                return set(store.all_domains()), store._domain_addresses(), store.status, store._complete_dns_domains()
        if not (previous / "domains.txt").is_file():
            raise ValueError("Comparison folder must contain scan.sqlite3 or domains.txt")
        domains = {line.strip().lower() for line in (previous / "domains.txt").read_text(encoding="utf-8-sig").splitlines() if line.strip()}
        addresses: dict[str, set[str]] = {}
        mapping = previous / "domain_ip.txt"
        if mapping.is_file():
            for line in mapping.read_text(encoding="utf-8-sig").splitlines():
                if not line.strip():
                    continue
                if " -> " not in line:
                    raise ValueError(f"Invalid comparison IP mapping: {line!r}")
                domain, ip = line.split(" -> ", 1)
                domain, ip = domain.strip().lower(), str(ipaddress.ip_address(ip.strip()))
                domains.add(domain)
                addresses.setdefault(domain, set()).add(ip)
        return domains, addresses, "unknown", set(addresses)

    @staticmethod
    def validate_baseline(previous: Path) -> None:
        SessionStore._baseline(previous)

    def compare(self, previous: Path) -> dict:
        self._writable()
        if Path(previous).resolve() == self.path.resolve():
            raise ValueError("A session cannot be compared with itself")
        old_domains, old_addresses, old_status, old_complete = self._baseline(previous)
        domains, addresses = set(self.all_domains()), self._domain_addresses()
        returning = domains & old_domains
        comparable = returning & self._complete_dns_domains() & old_complete & old_addresses.keys()
        changed = [{"domain": domain, "previous_ips": sorted(old_addresses[domain], key=_ip_key),
                    "current_ips": sorted(addresses.get(domain, set()), key=_ip_key)}
                   for domain in sorted(comparable) if old_addresses[domain] != addresses.get(domain, set())]
        report = {"previous_session": str(Path(previous).resolve()), "current_session": str(self.path.resolve()),
                  "previous_status": old_status, "current_status": self.status,
                  "new_domains": sorted(domains - old_domains), "returning_domains": sorted(returning),
                  "missing_domains": sorted(old_domains - domains), "changed_ips": changed,
                  "ip_comparison_skipped": sorted(returning - comparable),
                  "missing_domains_meaning": "Not found in this scan; this is not evidence that a domain is offline."}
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
