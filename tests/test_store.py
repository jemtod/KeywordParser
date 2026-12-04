"""Offline regression tests for durable sessions and report exports."""

import csv
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scan_store import DATABASE_NAME, SessionStore


def record(keyword="archive", region="ID", url="https://www.example.com/manual.pdf",
           engine="bing", found_at="2026-12-04T08:00:00+00:00"):
    return {"keyword": keyword, "region": region, "engine": engine,
            "query": keyword, "url": url, "found_at": found_at}


class SessionStoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="scanner-store-test-")
        self.root = Path(self.temporary.name)
        self.stores = []

    def tearDown(self):
        for store in self.stores:
            try:
                store.close()
            except sqlite3.ProgrammingError:
                pass
        self.temporary.cleanup()

    def create(self, **config):
        values = {"keywords": ["archive"], "regions": ["ID"], "max_results": 10}
        values.update(config)
        store = SessionStore.create(self.root, values)
        self.stores.append(store)
        return store

    def reopen(self, store, **kwargs):
        path = store.path
        store.close()
        self.stores.remove(store)
        store = SessionStore.open(path, **kwargs)
        self.stores.append(store)
        return store

    def add(self, store, rows=None, status="success", errors=None, requests=2,
            failed_requests=0, keyword="archive", region="ID"):
        store.record_job(keyword, region, rows if rows is not None else [record()],
                         status, errors or [], requests, failed_requests)

    def test_new_sessions_never_overwrite_previous_or_legacy_files(self):
        legacy = self.root / "urls.txt"
        legacy.write_text("https://old.example/\n", encoding="utf-8")
        first = self.create()
        self.add(first)
        second = self.create()
        self.assertNotEqual(first.path, second.path)
        self.assertEqual(legacy.read_text(), "https://old.example/\n")
        self.assertIn("manual.pdf", (first.path / "urls.txt").read_text())
        self.assertEqual((second.path / "urls.txt").read_text(), "")

    def test_resume_skips_success_but_retries_partial_failed_and_unstarted(self):
        store = self.create(keywords=["archive", "partial", "failed", "unstarted"])
        self.add(store)
        self.add(store, rows=[], status="partial", keyword="partial",
                 errors=[{"engine": "bing", "error": "HTTP 429"}], failed_requests=1)
        self.add(store, rows=[], status="failed", keyword="failed",
                 errors=[{"engine": "bing", "error": "timeout"}], failed_requests=2)
        store.finish("partial")
        store = self.reopen(store)
        self.assertEqual(store.pending_jobs(), [("partial", "ID"), ("failed", "ID"),
                                               ("unstarted", "ID")])
        self.add(store, rows=[], keyword="partial", requests=4)
        self.assertEqual(store.stats()["requests"], 10)
        self.assertEqual(store.stats()["failed_requests"], 3)
        self.assertEqual(store.stats()["jobs_success"], 2)

    def test_provenance_deduplicates_while_retaining_engines_and_earliest_time(self):
        store = self.create()
        self.add(store, [record(), record(engine="duckduckgo")])
        self.add(store, [record(found_at="2026-12-04T07:00:00+00:00")])
        self.add(store, [record(found_at="2026-12-04T09:00:00+00:00")])
        store.record_dns("www.example.com", ["192.0.2.9", "192.0.2.3", "192.0.2.9"], None)
        store.finish("success")
        exported = [json.loads(line) for line in (store.path / "results.jsonl").read_text().splitlines()]
        self.assertEqual(len(exported), 2)
        self.assertEqual(store.stats()["urls"], 1)
        self.assertEqual(store.stats()["domains"], 1)
        bing = next(row for row in exported if row["engine"] == "bing")
        self.assertEqual(bing["found_at"], "2026-12-04T07:00:00.000000+00:00")
        self.assertEqual(bing["ips"], ["192.0.2.3", "192.0.2.9"])
        self.assertEqual(bing["domain"], "example.com")
        rows = list(csv.DictReader(io.StringIO((store.path / "results.csv").read_text())))
        self.assertEqual(rows[0]["ips"], "192.0.2.3;192.0.2.9")
        self.assertEqual(rows[0]["query"], "archive")

    def test_result_text_is_saved_before_dns(self):
        store = self.create()
        self.add(store)
        self.assertEqual((store.path / "urls.txt").read_text(), "https://www.example.com/manual.pdf\n")
        self.assertEqual((store.path / "domains.txt").read_text(), "example.com\n")
        self.assertEqual(store.domains_needing_dns(), ["www.example.com"])
        self.assertEqual(store.all_domains(), ["example.com"])

    def test_resume_repairs_export_after_append_failure_following_commit(self):
        store = self.create()
        with patch.object(store, "_append", side_effect=OSError("simulated interrupted write")):
            with self.assertRaises(OSError):
                self.add(store)
        store = self.reopen(store)
        self.assertEqual(store.pending_jobs(), [])
        self.assertEqual((store.path / "urls.txt").read_text().splitlines(),
                         ["https://www.example.com/manual.pdf"])
        self.assertEqual(store.stats()["urls"], 1)

    def test_invalid_batch_does_not_partially_commit(self):
        store = self.create()
        with self.assertRaises(ValueError):
            self.add(store, [record(), record(region="US")])
        self.assertEqual(store.stats()["urls"], 0)
        self.assertEqual(store.pending_jobs(), [("archive", "ID")])

    def test_failed_dns_is_retried_after_resume_and_success_is_cached(self):
        store = self.create()
        self.add(store, [record(), record(url="https://second.example/report")])
        store.record_dns("www.example.com", [], "DNS timeout")
        store.record_dns("second.example", ["192.0.2.1"], None)
        store = self.reopen(store)
        self.assertEqual(store.domains_needing_dns(), ["www.example.com"])
        store.record_dns("www.example.com", ["192.0.2.1"], None)
        self.assertEqual(store.domains_needing_dns(), [])
        self.assertEqual(store.stats()["ips"], 1)
        self.assertEqual(store.stats()["dns_failed"], 0)
        self.assertEqual((store.path / "ips.txt").read_text().splitlines(), ["192.0.2.1"])

    def test_dns_replacement_removes_stale_pairs_and_does_not_duplicate_shared_ip(self):
        store = self.create()
        self.add(store, [record(), record(url="https://second.example/report")])
        store.record_dns("www.example.com", ["192.0.2.1"], "incomplete")
        store.record_dns("second.example", ["192.0.2.1"], None)
        store.record_dns("www.example.com", ["192.0.2.2"], None)
        pairs = (store.path / "domain_ip.txt").read_text().splitlines()
        self.assertNotIn("example.com -> 192.0.2.1", pairs)
        self.assertIn("second.example -> 192.0.2.1", pairs)
        self.assertEqual(set((store.path / "ips.txt").read_text().splitlines()),
                         {"192.0.2.1", "192.0.2.2"})

    def test_errors_and_summary_distinguish_failed_requests_and_dns(self):
        store = self.create()
        error = {"engine": "bing", "error": "HTTP 429", "query": "archive"}
        self.add(store, status="partial", errors=[error], requests=4, failed_requests=3)
        store.record_dns("www.example.com", [], "DNS timeout")
        store.finish("partial")
        summary = json.loads((store.path / "summary.json").read_text())
        errors = json.loads((store.path / "errors.json").read_text())
        self.assertEqual(summary["status"], "partial")
        self.assertEqual(summary["failed_requests"], 3)
        self.assertEqual(summary["pending_jobs"], 1)
        self.assertGreaterEqual(summary["duration_seconds"], 0)
        self.assertEqual(errors["jobs"][0]["errors"], [error])
        self.assertEqual(errors["dns"], [{"hostname": "www.example.com", "error": "DNS timeout"}])

    def test_read_only_open_changes_no_files_and_cannot_write(self):
        store = self.create()
        self.add(store)
        store.finish("success")
        path = store.path
        store.close()
        self.stores.remove(store)
        snapshot = {file.name: (file.read_bytes(), file.stat().st_mtime_ns)
                    for file in path.iterdir()}
        reader = SessionStore.open(path, read_only=True)
        try:
            self.assertEqual(reader.pending_jobs(), [])
            self.assertEqual(reader.stats()["urls"], 1)
            self.assertEqual(reader.status, "success")
            with self.assertRaises(OSError):
                reader.export()
        finally:
            reader.close()
        self.assertEqual(snapshot, {file.name: (file.read_bytes(), file.stat().st_mtime_ns)
                                   for file in path.iterdir()})

    def test_second_writer_is_rejected_and_lock_is_released_on_close(self):
        store = self.create()
        with self.assertRaises(OSError):
            SessionStore.open(store.path)
        store = self.reopen(store)
        self.assertEqual(store.status, "running")

    def test_comparison_detects_new_missing_returning_and_real_ip_changes(self):
        previous = self.create()
        self.add(previous, [record(), record(url="https://missing.example/report")])
        previous.record_dns("www.example.com", ["192.0.2.1"], None)
        previous.record_dns("missing.example", ["192.0.2.2"], None)
        previous.finish("success")
        current = self.create()
        self.add(current, [record(), record(url="https://new.example/report")])
        current.record_dns("www.example.com", ["192.0.2.3"], None)
        current.record_dns("new.example", ["192.0.2.4"], None)
        current.finish("success")
        result = current.compare(previous.path)
        self.assertEqual(result["new_domains"], ["new.example"])
        self.assertEqual(result["returning_domains"], ["example.com"])
        self.assertEqual(result["missing_domains"], ["missing.example"])
        self.assertEqual(result["changed_ips"], [{"domain": "example.com",
            "previous_ips": ["192.0.2.1"], "current_ips": ["192.0.2.3"]}])
        self.assertEqual(result["previous_status"], "success")
        self.assertEqual(result["current_status"], "success")
        self.assertIn("not evidence", result["missing_domains_meaning"])
        self.assertTrue((current.path / "comparison.json").is_file())

    def test_dns_failure_is_not_reported_as_ip_disappearance(self):
        previous = self.create()
        self.add(previous)
        previous.record_dns("www.example.com", ["192.0.2.1"], None)
        current = self.create()
        self.add(current)
        current.record_dns("www.example.com", [], "DNS timeout")
        current.finish("partial")
        result = current.compare(previous.path)
        self.assertEqual(result["changed_ips"], [])
        self.assertEqual(result["ip_comparison_skipped"], ["example.com"])

    def test_legacy_comparison_and_validation_do_not_create_files(self):
        legacy = self.root / "old-results"
        legacy.mkdir()
        (legacy / "domains.txt").write_text("example.com\nmissing.example\n")
        (legacy / "domain_ip.txt").write_text("example.com -> 192.0.2.1\n")
        before = sorted(path.name for path in legacy.iterdir())
        SessionStore.validate_baseline(legacy)
        self.assertEqual(before, sorted(path.name for path in legacy.iterdir()))
        store = self.create()
        self.add(store)
        store.record_dns("www.example.com", ["192.0.2.2"], None)
        report = store.compare(legacy)
        self.assertEqual(report["previous_status"], "unknown")
        self.assertEqual(len(report["changed_ips"]), 1)
        with self.assertRaises(ValueError):
            SessionStore.validate_baseline(self.root / "does-not-exist")
        self.assertFalse((self.root / "does-not-exist").exists())

    def test_invalid_schema_is_rejected_without_replacing_database(self):
        store = self.create()
        path = store.path
        store.connection.execute("UPDATE metadata SET value='999' WHERE key='schema_version'")
        store.connection.commit()
        store.close()
        self.stores.remove(store)
        before = (path / DATABASE_NAME).read_bytes()
        with self.assertRaises(ValueError):
            SessionStore.open(path)
        self.assertEqual(before, (path / DATABASE_NAME).read_bytes())

    def test_retry_does_not_exceed_result_cap_and_retains_selected_provenance(self):
        store = self.create(max_results=1)
        self.add(store, status="partial", errors=[{"engine": "bing", "error": "timeout"}])
        self.add(store, [record(url="https://new.example/report"), record(engine="duckduckgo")])
        store.export()
        self.assertEqual(store.stats()["urls"], 1)
        self.assertEqual(store.all_domains(), ["example.com"])
        rows = [json.loads(line) for line in (store.path / "results.jsonl").read_text().splitlines()]
        self.assertEqual({row["engine"] for row in rows}, {"bing", "duckduckgo"})

    def test_disabled_dns_is_skipped_in_summary_instead_of_pending(self):
        store = self.create(dns=False)
        self.add(store)
        store.finish("success")
        summary = json.loads((store.path / "summary.json").read_text())
        self.assertEqual(summary["dns_pending"], 0)
        self.assertEqual(summary["dns_skipped"], 1)

    def test_invalid_config_is_rejected_before_creating_output(self):
        root = self.root / "not-created"
        with self.assertRaises(ValueError):
            SessionStore.create(root, {"keywords": "archive", "regions": ["ID"]})
        self.assertFalse(root.exists())
        store = self.create()
        path = store.path
        store.connection.execute("UPDATE metadata SET value=? WHERE key='config'",
                                 (json.dumps({"keywords": [], "regions": ["ID"]}),))
        store.connection.commit()
        store.close()
        self.stores.remove(store)
        with self.assertRaises(ValueError):
            SessionStore.open(path, read_only=True)

    def page(self, store, engine="bing", page=1, rows=None, status="success", requests=1, failed=0):
        return store.record_page("archive", "ID", engine, "archive", page,
                                 rows if rows is not None else [record(engine=engine)],
                                 status, [] if status == "success" else [{"engine": engine, "message": "HTTP 429"}],
                                 requests, failed)

    def test_successful_pages_survive_resume_and_only_failed_page_is_remaining(self):
        store = self.create(extra_pages=0)
        self.page(store)
        self.page(store, "duckduckgo", status="failed", requests=3, failed=3, rows=[])
        self.assertEqual(store.finish_job("archive", "ID", "partial"), "partial")
        self.assertEqual(store.stats()["requests"], 4)
        store = self.reopen(store)
        self.assertEqual(store.successful_pages("archive", "ID"), {("bing", "archive", 1)})
        self.assertEqual(store.remaining_request_count(), 1)
        self.page(store, "duckduckgo")
        self.assertEqual(store.finish_job("archive", "ID", "success"), "success")
        self.assertEqual(store.remaining_request_count(), 0)
        self.assertEqual(store.stats()["requests"], 5)
        self.assertEqual(store.stats()["failed_requests"], 3)
        store.finish("success")
        errors = json.loads((store.path / "errors.json").read_text())
        self.assertEqual(errors["pages"], [])
        self.assertEqual(errors["jobs"], [])

    def test_page_commit_preserves_records_and_checkpoint_after_append_failure(self):
        store = self.create(extra_pages=0)
        with patch.object(store, "_append", side_effect=OSError("disk interrupted after commit")):
            with self.assertRaises(OSError):
                self.page(store)
        store = self.reopen(store)
        self.assertEqual(store.successful_pages("archive", "ID"), {("bing", "archive", 1)})
        self.assertEqual(store.remaining_request_count(), 1)
        self.assertEqual(store.stats()["urls"], 1)
        self.assertEqual((store.path / "hostnames.txt").read_text(), "www.example.com\n")

    def test_unattempted_pages_cannot_be_marked_success_by_whole_job_outcome(self):
        store = self.create(extra_pages=1)
        self.page(store)
        self.assertEqual(store.finish_job("archive", "ID", "success"), "partial")
        self.assertEqual(store.pending_jobs(), [("archive", "ID")])
        self.assertEqual(store.remaining_request_count(), 3)

    def test_single_engine_request_plan_uses_only_selected_engine(self):
        store = self.create(engines=["bing"], extra_pages=0)
        self.assertEqual(store.remaining_request_count(), 1)
        self.page(store)
        self.assertEqual(store.finish_job("archive", "ID", "success"), "success")
        self.assertEqual(store.remaining_request_count(), 0)
        with self.assertRaises(ValueError):
            self.page(store, "duckduckgo")

    def test_page_result_cap_preserves_selected_url_and_its_new_provenance(self):
        store = self.create(max_results=1, extra_pages=0)
        self.assertEqual(self.page(store), ["www.example.com"])
        rows = [record(engine="duckduckgo", url="https://rejected.example/doc"), record(engine="duckduckgo")]
        self.assertEqual(self.page(store, "duckduckgo", rows=rows), [])
        self.assertEqual(store.all_hostnames(), ["www.example.com"])
        self.assertEqual(store.stats()["urls"], 1)
        self.assertEqual(store.connection.execute("SELECT COUNT(*) FROM results").fetchone()[0], 2)

    def test_ipv6_and_exact_www_hostname_are_not_assigned_to_apex(self):
        store = self.create()
        self.add(store, [record(), record(url="https://example.com/apex")])
        store.record_dns("www.example.com", ["2001:db8::2"], None)
        store.record_dns("example.com", ["192.0.2.1"], None)
        store.finish("success")
        rows = {row["hostname"]: row for row in map(json.loads, (store.path / "results.jsonl").read_text().splitlines())}
        self.assertEqual(rows["www.example.com"]["ips"], ["2001:db8::2"])
        self.assertEqual(rows["example.com"]["ips"], ["192.0.2.1"])
        self.assertEqual(rows["www.example.com"]["domain"], "example.com")
        self.assertEqual(set((store.path / "domain_ip.txt").read_text().splitlines()),
                         {"example.com -> 192.0.2.1", "example.com -> 2001:db8::2"})
        self.assertEqual(set((store.path / "hostname_ip.txt").read_text().splitlines()),
                         {"example.com -> 192.0.2.1", "www.example.com -> 2001:db8::2"})

    def test_partial_hostname_dns_does_not_create_false_domain_ip_change(self):
        previous = self.create()
        self.add(previous, [record(), record(url="https://example.com/apex")])
        previous.record_dns("example.com", ["192.0.2.1"], None)
        previous.record_dns("www.example.com", ["192.0.2.2"], None)
        current = self.create()
        self.add(current, [record(), record(url="https://example.com/apex")])
        current.record_dns("example.com", ["192.0.2.1"], None)
        current.record_dns("www.example.com", [], "timeout")
        report = current.compare(previous.path)
        self.assertEqual(report["changed_ips"], [])
        self.assertEqual(report["ip_comparison_skipped"], ["example.com"])

    def test_paused_session_exports_stop_reason_and_pending_pages(self):
        store = self.create(extra_pages=0)
        self.page(store)
        store.finish_job("archive", "ID", "paused")
        store.finish("paused", stop_reason="request_budget")
        summary = json.loads((store.path / "summary.json").read_text())
        self.assertEqual(summary["status"], "paused")
        self.assertEqual(summary["stop_reason"], "request_budget")
        self.assertEqual(summary["remaining_requests"], 1)
        self.assertEqual(summary["pending_jobs"], 1)
        store = self.reopen(store)
        self.assertEqual(store.stop_reason, "request_budget")

    def legacy_session(self, urls=None):
        path = self.root / "schema-v1"
        path.mkdir()
        db = sqlite3.connect(path / DATABASE_NAME)
        db.executescript("""
            CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE jobs(keyword TEXT,region TEXT,status TEXT,errors TEXT,requests INTEGER,
                failed_requests INTEGER,attempts INTEGER,updated_at TEXT,PRIMARY KEY(keyword,region));
            CREATE TABLE results(keyword TEXT,region TEXT,engine TEXT,query TEXT,url TEXT,domain TEXT,
                found_at TEXT,PRIMARY KEY(keyword,region,engine,query,url));
            CREATE INDEX results_url ON results(url);
            CREATE INDEX results_domain ON results(domain);
            CREATE TABLE dns(domain TEXT PRIMARY KEY,error TEXT,updated_at TEXT);
            CREATE TABLE domain_ips(domain TEXT,ip TEXT,PRIMARY KEY(domain,ip));
            CREATE INDEX domain_ips_ip ON domain_ips(ip);
        """)
        config = {"keywords": ["archive", "retry"], "regions": ["ID"], "max_results": 10, "extra_pages": 0}
        db.executemany("INSERT INTO metadata VALUES (?,?)", [("schema_version", "1"), ("config", json.dumps(config)),
                       ("started_at", "2026-01-01T00:00:00+00:00"), ("status", "partial"), ("duration_seconds", "2.5")])
        db.execute("INSERT INTO jobs VALUES ('archive','ID','success','[]',2,0,1,'2026-01-01T00:00:00+00:00')")
        db.execute("INSERT INTO jobs VALUES ('retry','ID','partial','[]',2,1,1,'2026-01-01T00:00:00+00:00')")
        for url in urls or ["https://www.example.com/manual.pdf", "https://example.com/apex"]:
            db.execute("INSERT INTO results VALUES ('archive','ID','bing','archive',?,'example.com','2026-01-01T00:00:00+00:00')", (url,))
        db.execute("INSERT INTO dns VALUES ('example.com',NULL,'2026-01-01T00:00:00+00:00')")
        db.execute("INSERT INTO domain_ips VALUES ('example.com','192.0.2.1')")
        db.commit()
        db.close()
        return path

    def test_v1_read_only_inspection_does_not_migrate_and_derives_exact_hostname(self):
        path = self.legacy_session()
        before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in path.iterdir()}
        with SessionStore.open(path, read_only=True) as store:
            self.assertTrue(store.legacy)
            self.assertEqual(store.all_hostnames(), ["example.com", "www.example.com"])
            self.assertEqual(store.hostnames_needing_dns(), ["www.example.com"])
            self.assertEqual(store.pending_jobs(), [("retry", "ID")])
            self.assertEqual(store.remaining_request_count(), 2)
            self.assertEqual(store.config["engines"], ["bing", "duckduckgo"])
            self.assertEqual(store.config["lang"], "id")
        self.assertEqual(before, {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in path.iterdir()})

    def test_v1_migration_retains_results_jobs_and_only_valid_hostname_dns(self):
        path = self.legacy_session()
        store = SessionStore.open(path)
        self.stores.append(store)
        self.assertFalse(store.legacy)
        self.assertEqual(store.connection.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()[0], "2")
        self.assertEqual(store.pending_jobs(), [("retry", "ID")])
        self.assertEqual(store.hostnames_needing_dns(), ["www.example.com"])
        self.assertEqual(store.stats()["urls"], 2)
        self.assertEqual(store.stats()["requests"], 4)
        exported = {row["hostname"]: row for row in map(json.loads, (path / "results.jsonl").read_text().splitlines())}
        self.assertEqual(exported["example.com"]["ips"], ["192.0.2.1"])
        self.assertEqual(exported["www.example.com"]["ips"], [])
        self.assertEqual(store.successful_pages("retry", "ID"), set())
        store.record_dns("www.example.com", ["2001:db8::2"], None)
        self.assertEqual(store.hostnames_needing_dns(), [])

    def test_v1_www_only_apex_dns_is_discarded_instead_of_misattributed(self):
        path = self.legacy_session(["https://www.example.com/manual.pdf"])
        store = SessionStore.open(path)
        self.stores.append(store)
        self.assertEqual(store.stats()["ips"], 0)
        self.assertEqual(store.hostnames_needing_dns(), ["www.example.com"])

    def test_v1_failed_migration_rolls_back_schema_and_preserves_database(self):
        path = self.legacy_session(["malformed"])
        before = (path / DATABASE_NAME).read_bytes()
        with self.assertRaises(ValueError):
            SessionStore.open(path)
        self.assertEqual(before, (path / DATABASE_NAME).read_bytes())
        db = sqlite3.connect(path / DATABASE_NAME)
        try:
            self.assertEqual(db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()[0], "1")
            self.assertNotIn("hostname", [row[1] for row in db.execute("PRAGMA table_info(results)")])
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
