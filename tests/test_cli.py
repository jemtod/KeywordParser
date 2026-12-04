"""Exercise complete CLI sessions with offline HTTP/DNS responses."""

from contextlib import redirect_stderr, redirect_stdout
import csv
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlparse
from urllib.parse import parse_qs
from urllib.error import HTTPError

import dork
from keyword_search import ResultRecord, SearchResult
from scan_store import SessionStore


def result(keyword, region, url="https://example.com/report.pdf", *, failed=False):
    return SearchResult(
        records=[] if failed else [ResultRecord(keyword, region, "bing", keyword, url, "2026-01-01T00:00:00+00:00")],
        errors=[{"engine": "bing", "message": "HTTP 429"}] if failed else [],
        requests=3 if failed else 2, failed_requests=3 if failed else 0,
        successful_requests=0 if failed else 2,
    )


class Response:
    def __init__(self, body):
        self.body = body.encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def read(self, size=-1):
        return self.body[:size] if size >= 0 else self.body


class CLITests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="keyword-cli-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.out = self.root / "results"

    def invoke(self, argv):
        output, error = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            code = dork.main(argv)
        return code, output.getvalue(), error.getvalue()

    def options(self, *keywords):
        return [*keywords, "--regions", "ID", "--max-results", "2", "--extra-pages", "0",
                "--workers", "1", "--delay", "0", "--output", str(self.out)]

    def session(self):
        return next(self.out.iterdir())

    def test_dry_run_has_exact_query_estimate_and_no_side_effects(self):
        with patch("keyword_search.urlopen") as http, patch("dork.resolve_domain") as dns:
            code, output, _ = self.invoke(self.options("archive", "public archive", "site:example.com archive") + ["--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("Planned requests: 8; up to 24", output)
        self.assertFalse(self.out.exists())
        http.assert_not_called()
        dns.assert_not_called()

    def test_positional_keywords_do_not_implicitly_add_default_file(self):
        default = self.root / "keyword.txt"
        default.write_text("from default\n", encoding="utf-8")
        parser = dork.build_parser()
        with patch.object(dork, "DEFAULT_KEYWORDS_FILE", default):
            self.assertEqual(dork.new_config(parser.parse_args(["direct", "--regions", "ID"]))["keywords"], ["direct"])
            self.assertEqual(dork.new_config(parser.parse_args(["direct", "--file", str(default), "--regions", "ID"]))["keywords"], ["direct", "from default"])
            self.assertEqual(dork.new_config(parser.parse_args(["--regions", "ID"]))["keywords"], ["from default"])

    def test_filters_domain_boundaries_exclusion_and_encoded_extensions(self):
        match = dork.URLFilter(("example.com",), ("old.example.com",), ("pdf", "docx"))
        self.assertTrue(match("https://docs.example.com/Report.%70DF?download=1"))
        self.assertFalse(match("https://otherexample.com/report.pdf"))
        self.assertFalse(match("https://old.example.com/report.pdf"))
        self.assertFalse(match("https://example.com/page?file=report.pdf"))
        self.assertEqual(dork.parse_extensions([".PDF,docx", "pdf"]), ["pdf", "docx"])
        self.assertEqual(dork.normalize_domain_filter("*.EXAMPLE.com."), "example.com")

    def test_invalid_numeric_and_filter_options_fail_before_creating_output(self):
        for flag, value in [("--delay", "nan"), ("--delay", "inf"), ("--workers", "0"),
                            ("--timeout", "0"), ("--extra-pages", "-1"),
                            ("--include-domain", "https://example.com/path"), ("--extensions", "pdf,")]:
            with self.subTest(flag=flag, value=value), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    dork.main(self.options("archive") + [flag, value, "--dry-run"])
                self.assertEqual(error.exception.code, 2)
        self.assertFalse(self.out.exists())

    def test_large_plan_keeps_requested_worker_count(self):
        keywords = self.root / "many.txt"
        keywords.write_text("\n".join(f"word{x}" for x in range(5001)), encoding="utf-8")
        code, output, _ = self.invoke(self.options() + ["--file", str(keywords), "--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("5001 jobs", output)
        self.assertIn("Workers: 1;", output)
        self.assertFalse(self.out.exists())

    def test_full_http_pipeline_saves_metadata_and_urls_before_dns(self):
        checkpoints = []
        calls = []

        def fetch(request, timeout):
            calls.append(request.full_url)
            if urlparse(request.full_url).hostname == "www.bing.com":
                return Response('<li class="b_algo"><h2><a href="https://example.com/report.pdf">Report</a></h2></li>')
            return Response('<a class="result__a" href="https://example.com/report.pdf">Report</a>')

        def dns(domain, timeout):
            checkpoints.append((self.session() / "urls.txt").read_text(encoding="utf-8"))
            return ["192.0.2.1"], None

        with patch("keyword_search.urlopen", side_effect=fetch), patch("dork.resolve_domain", side_effect=dns):
            code, _, _ = self.invoke(self.options("public archive"))
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 4)
        self.assertEqual(checkpoints, ["https://example.com/report.pdf\n"])
        session = self.session()
        rows = [json.loads(line) for line in (session / "results.jsonl").read_text().splitlines()]
        self.assertEqual(len(rows), 4)
        self.assertEqual({row["engine"] for row in rows}, {"bing", "duckduckgo"})
        self.assertTrue(all(row["ips"] == ["192.0.2.1"] and row["region"] == "ID" for row in rows))
        with (session / "results.csv").open(newline="", encoding="utf-8") as source:
            self.assertEqual(len(list(csv.DictReader(source))), 4)
        self.assertEqual(json.loads((session / "summary.json").read_text())["status"], "success")

    def test_resume_retries_failed_jobs_and_retains_successes(self):
        def initial(keyword, *args, region, **kwargs):
            return result(keyword, region, failed=keyword == "two")

        with patch("dork.search_keyword", side_effect=initial):
            code, _, error = self.invoke(self.options("one", "two") + ["--no-dns"])
        self.assertEqual(code, 1)
        self.assertIn("HTTP 429", error)
        session = self.session()
        with patch("dork.search_keyword", side_effect=lambda keyword, *args, region, **kwargs: result(keyword, region)) as search:
            code, _, _ = self.invoke(["--resume", str(session)])
        self.assertEqual(code, 0)
        self.assertEqual([call.args[0] for call in search.call_args_list], ["two"])
        summary = json.loads((session / "summary.json").read_text())
        self.assertEqual(summary["jobs_success"], 2)
        self.assertEqual(summary["requests"], 7)
        self.assertEqual(summary["failed_requests"], 3)
        self.assertEqual(json.loads((session / "errors.json").read_text())["jobs"], [])

    def test_resume_retries_dns_without_repeating_search_and_dry_run_is_read_only(self):
        with patch("dork.search_keyword", side_effect=lambda keyword, *args, region, **kwargs: result(keyword, region)), patch("dork.resolve_domain", return_value=([], "DNS timeout")):
            code, _, _ = self.invoke(self.options("archive"))
        self.assertEqual(code, 1)
        session = self.session()
        before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in session.iterdir()}
        with patch("dork.search_keyword") as search, patch("dork.resolve_domain") as dns:
            code, output, _ = self.invoke(["--resume", str(session), "--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("0 jobs", output)
        self.assertIn("Hostnames awaiting DNS: 1", output)
        self.assertEqual(before, {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in session.iterdir()})
        search.assert_not_called()
        dns.assert_not_called()
        with patch("dork.search_keyword") as search, patch("dork.resolve_domain", return_value=(["192.0.2.2"], None)) as dns:
            code, _, _ = self.invoke(["--resume", str(session)])
        self.assertEqual(code, 0)
        search.assert_not_called()
        dns.assert_called_once()
        self.assertEqual(json.loads((session / "summary.json").read_text())["dns_failed"], 0)

    def test_resume_rejects_configuration_changes(self):
        with patch("dork.search_keyword", side_effect=lambda keyword, *args, region, **kwargs: result(keyword, region)):
            self.invoke(self.options("archive") + ["--no-dns"])
        session = self.session()
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            dork.main(["--resume", str(session), "--workers", "2"])
        self.assertEqual(error.exception.code, 2)

    def test_resume_only_resolves_domains_accepted_under_saved_result_cap(self):
        def partial(keyword, *args, region, **kwargs):
            outcome = result(keyword, region, "https://first.example/a.pdf")
            outcome.errors = [{"engine": "duckduckgo", "message": "HTTP 429"}]
            return outcome

        with patch("dork.search_keyword", side_effect=partial), patch("dork.resolve_domain", return_value=(["192.0.2.1"], None)):
            code, _, _ = self.invoke(self.options("archive") + ["--max-results", "1"])
        self.assertEqual(code, 1)
        session = self.session()
        with patch("dork.search_keyword", side_effect=lambda keyword, *args, region, **kwargs: result(keyword, region, "https://second.example/b.pdf")), patch("dork.resolve_domain") as dns:
            code, _, _ = self.invoke(["--resume", str(session)])
        self.assertEqual(code, 0)
        dns.assert_not_called()
        self.assertEqual((session / "domains.txt").read_text(), "first.example\n")
        self.assertEqual(json.loads((session / "summary.json").read_text())["urls"], 1)

    def test_search_and_dns_are_independent_without_exceeding_worker_limit(self):
        lock = threading.Lock()
        both_searches = threading.Event()
        dns_started = threading.Event()
        search_finished_while_dns_waited = threading.Event()
        active = peak = 0
        visited = []

        def search(keyword, *args, region, **kwargs):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
                if active == 2:
                    both_searches.set()
            if keyword in {"one", "two"}:
                if not both_searches.wait(3):
                    raise RuntimeError("search workers did not overlap")
            else:
                if not dns_started.wait(3):
                    raise RuntimeError("DNS never started")
                search_finished_while_dns_waited.set()
            with lock:
                active -= 1
                visited.append(keyword)
            return result(keyword, region)

        def dns(domain, timeout):
            dns_started.set()
            if not search_finished_while_dns_waited.wait(3):
                return [], "search blocked behind DNS"
            return ["192.0.2.1"], None

        with patch("dork.search_keyword", side_effect=search), patch("dork.resolve_domain", side_effect=dns):
            code, _, error = self.invoke(self.options("one", "two", "three") + ["--workers", "2"])
        self.assertEqual(code, 0, error)
        self.assertEqual(set(visited), {"one", "two", "three"})
        self.assertEqual(peak, 2)

    def test_new_sessions_preserve_old_output_and_comparison_is_written(self):
        with patch("dork.search_keyword", side_effect=lambda keyword, *args, region, **kwargs: result(keyword, region)), patch("dork.resolve_domain", return_value=(["192.0.2.1"], None)):
            self.assertEqual(self.invoke(self.options("archive"))[0], 0)
        previous = self.session()
        old_bytes = (previous / "results.jsonl").read_bytes()
        with patch("dork.search_keyword", side_effect=lambda keyword, *args, region, **kwargs: result(keyword, region)), patch("dork.resolve_domain", return_value=(["192.0.2.2"], None)):
            self.assertEqual(self.invoke(self.options("archive") + ["--compare", str(previous)])[0], 0)
        self.assertEqual((previous / "results.jsonl").read_bytes(), old_bytes)
        current = next(path for path in self.out.iterdir() if path != previous)
        diff = json.loads((current / "comparison.json").read_text())
        self.assertEqual(diff["returning_domains"], ["example.com"])
        self.assertEqual(diff["changed_ips"][0]["current_ips"], ["192.0.2.2"])

    def test_invalid_baseline_rejected_before_network_or_session_creation(self):
        with patch("dork.search_keyword") as search, redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                dork.main(self.options("archive") + ["--compare", str(self.root / "missing")])
        self.assertEqual(error.exception.code, 2)
        search.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_interrupt_checkpoints_inflight_results_for_resume(self):
        entered = threading.Event()
        real_wait = dork.wait
        first_wait = True

        def search(keyword, *args, region, stop_event, **kwargs):
            entered.set()
            if not stop_event.wait(3):
                raise RuntimeError("test cancellation did not arrive")
            outcome = result(keyword, region)
            outcome.interrupted = True
            return outcome

        def interrupt_once(*args, **kwargs):
            nonlocal first_wait
            if first_wait:
                first_wait = False
                self.assertTrue(entered.wait(3))
                raise KeyboardInterrupt
            return real_wait(*args, **kwargs)

        with patch("dork.search_keyword", side_effect=search), patch("dork.wait", side_effect=interrupt_once):
            code, _, _ = self.invoke(self.options("one", "two") + ["--no-dns"])
        self.assertEqual(code, 130)
        session = self.session()
        with SessionStore.open(session, read_only=True) as store:
            self.assertEqual(store.status, "interrupted")
            self.assertEqual(store.stats()["urls"], 1)
            self.assertEqual(store.pending_jobs(), [("one", "ID"), ("two", "ID")])
        with patch("dork.search_keyword", side_effect=lambda keyword, *args, region, **kwargs: result(keyword, region)):
            self.assertEqual(self.invoke(["--resume", str(session)])[0], 0)

    def test_languages_cover_help_progress_validation_and_resume_override(self):
        for lang, help_text in [("en", "Maximum parallel search jobs"), ("id", "Jumlah pekerjaan pencarian paralel")]:
            output = io.StringIO()
            with redirect_stdout(output), self.assertRaises(SystemExit) as exit:
                dork.main(["--lang", lang, "--help"])
            self.assertEqual(exit.exception.code, 0)
            self.assertIn(help_text, output.getvalue())
        with patch("dork.search_keyword", side_effect=lambda keyword, *args, region, **kwargs: result(keyword, region)):
            code, output, _ = self.invoke(self.options("archive") + ["--lang", "id", "--no-dns"])
        self.assertEqual(code, 0)
        self.assertIn("Progres", output)
        code, output, _ = self.invoke(["--resume", str(self.session()), "--lang", "en", "--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("No requests or file changes", output)
        self.assertEqual(json.loads((self.session() / "config.json").read_text())["lang"], "id")
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as exit:
            dork.main(["archive", "--regions", "ID", "--request-budget", "0", "--lang", "id"])
        self.assertEqual(exit.exception.code, 2)
        self.assertIn("harus lebih dari nol", err.getvalue())

    def test_single_engine_and_ipv6_resolve_actual_www_hostname(self):
        calls = []
        def fetch(request, **kwargs):
            calls.append(request.full_url)
            return Response('<li class="b_algo"><a href="https://www.example.com/a.pdf">a</a></li>')
        with patch("keyword_search.urlopen", side_effect=fetch), patch("dork.resolve_domain", return_value=(["192.0.2.1", "2001:db8::1"], None)) as dns:
            code, _, _ = self.invoke(self.options("archive") + ["--engines", "bing", "--ipv6"])
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(urlparse(calls[0]).hostname, "www.bing.com")
        self.assertEqual(dns.call_args.args[0], "www.example.com")
        self.assertEqual(dns.call_args.kwargs, {"ipv6": True})
        session = self.session()
        row = json.loads((session / "results.jsonl").read_text().splitlines()[0])
        self.assertEqual((row["hostname"], row["domain"]), ("www.example.com", "example.com"))
        self.assertEqual(row["ips"], ["192.0.2.1", "2001:db8::1"])
        self.assertEqual((session / "hostnames.txt").read_text(), "www.example.com\n")

    def test_resume_only_retries_failed_engine_page_and_estimate_is_exact(self):
        calls = []
        def fetch(request, **kwargs):
            parsed = urlparse(request.full_url)
            params = parse_qs(parsed.query)
            calls.append((parsed.hostname, params))
            if parsed.hostname == "html.duckduckgo.com" and params["s"] == ["0"]:
                raise HTTPError(request.full_url, 403, "blocked", {}, io.BytesIO())
            return Response('<a class="result__a" href="https://example.com/a.pdf">a</a>')
        with patch("keyword_search.urlopen", side_effect=fetch):
            code, _, _ = self.invoke(self.options("archive") + ["--extra-pages", "1", "--no-dns"])
        self.assertEqual(code, 1)
        self.assertEqual(len(calls), 4)
        session = self.session()
        code, output, _ = self.invoke(["--resume", str(session), "--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("Planned requests: 1;", output)
        calls.clear()
        with patch("keyword_search.urlopen", side_effect=lambda request, **kwargs: calls.append(request.full_url) or Response('<a class="result__a" href="https://example.com/a.pdf">a</a>')):
            code, _, _ = self.invoke(["--resume", str(session)])
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(urlparse(calls[0]).hostname, "html.duckduckgo.com")
        self.assertEqual(parse_qs(urlparse(calls[0]).query)["s"], ["0"])
        summary = json.loads((session / "summary.json").read_text())
        self.assertEqual((summary["requests"], summary["remaining_requests"]), (5, 0))

    def test_request_budget_is_global_and_resume_spends_a_fresh_budget(self):
        calls = []
        def fetch(request, **kwargs):
            calls.append(request.full_url)
            return Response('<a class="result__a" href="https://example.com/a.pdf">a</a>')
        with patch("keyword_search.urlopen", side_effect=fetch):
            code, _, _ = self.invoke(self.options("one", "two", "three") + ["--workers", "2", "--request-budget", "3", "--no-dns"])
        self.assertEqual(code, 3)
        self.assertEqual(len(calls), 3)
        session = self.session()
        summary = json.loads((session / "summary.json").read_text())
        self.assertEqual((summary["status"], summary["stop_reason"]), ("paused", "request_budget"))
        self.assertEqual((summary["requests"], summary["remaining_requests"]), (3, 3))
        with patch("keyword_search.urlopen", side_effect=fetch):
            code, _, _ = self.invoke(["--resume", str(session)])
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 6)
        self.assertEqual(json.loads((session / "summary.json").read_text())["requests"], 6)

    def test_time_limit_pauses_and_resume_runtime_override_does_not_change_saved_settings(self):
        def slow(request, **kwargs):
            time.sleep(0.08)
            return Response('<a class="result__a" href="https://example.com/a.pdf">a</a>')
        with patch("keyword_search.urlopen", side_effect=slow):
            code, _, _ = self.invoke(self.options("archive") + ["--max-duration", "0.03", "--no-dns"])
        self.assertEqual(code, 3)
        session = self.session()
        self.assertEqual(json.loads((session / "summary.json").read_text())["stop_reason"], "max_duration")
        with patch("keyword_search.urlopen", return_value=Response("<html></html>")):
            code, _, _ = self.invoke(["--resume", str(session), "--max-duration", "1", "--request-budget", "10"])
        self.assertEqual(code, 0)
        saved = json.loads((session / "config.json").read_text())
        self.assertEqual(saved["max_duration"], 0.03)
        self.assertIsNone(saved["request_budget"])

    def test_invalid_engines_and_budget_options_create_no_session(self):
        for extra in [["--engines", "other"], ["--engines", "bing,"], ["--request-budget", "0"],
                      ["--max-duration", "0"], ["--max-duration", "nan"], ["--max-duration", "inf"]]:
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exit:
                dork.main(self.options("archive") + extra)
            self.assertEqual(exit.exception.code, 2)
        self.assertFalse(self.out.exists())

    def test_queued_dns_does_not_start_after_duration_limit(self):
        calls = []
        lock = threading.Lock()
        def search(keyword, *args, region, **kwargs):
            return SearchResult(records=[ResultRecord(keyword, region, "bing", keyword,
                f"https://host{n}.example/a", "2026-01-01T00:00:00+00:00") for n in range(6)],
                requests=1, successful_requests=1)
        def dns(hostname, timeout):
            with lock:
                calls.append(hostname)
            time.sleep(0.15)
            return ["192.0.2.1"], None
        with patch("dork.search_keyword", side_effect=search), patch("dork.resolve_domain", side_effect=dns):
            code, _, _ = self.invoke(self.options("archive") + ["--max-results", "6", "--max-duration", "0.06"])
        self.assertEqual(code, 3)
        # One search worker gives two DNS workers; queued tasks must remain pending.
        self.assertLessEqual(len(calls), 2)
        summary = json.loads((self.session() / "summary.json").read_text())
        self.assertEqual(summary["dns_pending"], 6 - len(calls))
        self.assertEqual(summary["dns_failed"], 0)
        with patch("dork.search_keyword") as search, patch("dork.resolve_domain", return_value=(["192.0.2.1"], None)):
            code, _, _ = self.invoke(["--resume", str(self.session()), "--max-duration", "1"])
        self.assertEqual(code, 0)
        search.assert_not_called()


if __name__ == "__main__":
    unittest.main()
