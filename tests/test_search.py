import base64
import io
import socket
import subprocess
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.message import Message
from email.utils import format_datetime
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse

import keyword_search as search


class Response:
    def __init__(self, body):
        self.body = body.encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, *args):
        return self.body


class NoWaitLimiter:
    def __init__(self):
        self.calls = []
        self.pauses = []

    def acquire(self, engine, stop_event=None):
        self.calls.append(engine)
        return stop_event is None or not stop_event.is_set()

    def defer(self, engine, seconds):
        self.pauses.append((engine, seconds))


class ErrorLocalizationTests(unittest.TestCase):
    def test_app_errors_have_english_defaults_and_indonesian_display(self):
        messages = {
            "Search stopped before all requests completed": "Pencarian dihentikan sebelum semua request selesai",
            "Search response exceeds 4 MiB": "Respons pencarian melebihi 4 MiB",
            "Search engine requires human verification": "Mesin pencari meminta verifikasi manusia",
            "No IPv4 records": "Tidak ada record IPv4",
            "No A/AAAA records": "Tidak ada record A/AAAA",
            "DNS timed out after 0.25 seconds": "DNS timeout setelah 0.25 detik",
            "Could not parse HTML: invalid character": "HTML tidak dapat diparse: invalid character",
            "DNS resolution failed: [Errno 2] system error": "Resolusi DNS gagal: [Errno 2] system error",
        }
        for english, indonesian in messages.items():
            with self.subTest(message=english):
                self.assertEqual(search.localize_error(english, "en"), english)
                self.assertEqual(search.localize_error(english, "id"), indonesian)

    def test_system_errors_and_unknown_messages_are_preserved_verbatim(self):
        for message in ["HTTP 429", "[Errno -2] Name or service not known", "SSL: CERTIFICATE_VERIFY_FAILED", "custom integration error"]:
            for lang in ("en", "id"):
                with self.subTest(message=message, lang=lang):
                    self.assertEqual(search.localize_error(message, lang), message)


def result_html(*urls):
    return "".join(f'<a class="result__a" href="{url}">result</a>' for url in urls)


class URLTests(unittest.TestCase):
    def test_hostname_retains_www_and_normalizes_idna_and_trailing_dot(self):
        self.assertEqual(search.hostname_from_url("https://WWW.Example.COM./a"), "www.example.com")
        self.assertEqual(search.domain_from_url("https://WWW.Example.COM./a"), "example.com")
        self.assertEqual(search.hostname_from_url("https://www.bücher.example/a"), "www.xn--bcher-kva.example")
        self.assertEqual(search.hostname_from_url("https://[2001:db8::1]/a"), "2001:db8::1")
        self.assertEqual(search.hostname_from_url("https://[broken"), "")

    def test_regular_query_parameters_are_never_decoded(self):
        url = "https://example.com/view;version=2?url=https%3A%2F%2Fother.example%2Fa"
        self.assertEqual(search.unwrap_result_url(url), url)
        self.assertEqual(search.unwrap_result_url(url.replace("url=", "uddg=")), url.replace("url=", "uddg="))

    def test_redirect_decoding_is_restricted_to_known_paths_and_hosts(self):
        target = "https://Example.COM/a;b?c=d#fragment"
        encoded = base64.urlsafe_b64encode(target.encode()).decode().rstrip("=")
        self.assertEqual(
            search.unwrap_result_url(f"https://www.bing.com/ck/a?u=a1{encoded}"),
            "https://example.com/a;b?c=d",
        )
        lookalike = "https://bing.com.evil.example/ck/a?url=https%3A%2F%2Fexample.com"
        self.assertEqual(search.unwrap_result_url(lookalike), lookalike)
        ordinary = "https://www.bing.com/news?url=https%3A%2F%2Fexample.com"
        self.assertEqual(search.unwrap_result_url(ordinary), ordinary)

    def test_relative_duckduckgo_redirect(self):
        self.assertEqual(
            search.unwrap_result_url("//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fpaper.pdf", "https://html.duckduckgo.com/html/"),
            "https://example.com/paper.pdf",
        )
        self.assertEqual(
            search.unwrap_result_url("/l/?uddg=https%3A%2F%2Fexample.com", "https://html.duckduckgo.com/html/"),
            "https://example.com/",
        )

    def test_normalization_preserves_credentials_path_and_query_case(self):
        self.assertEqual(
            search.normalize_url("HTTPS://User:SeCrEt@Example.COM:8443/Path;V=2?Token=AbC#anchor"),
            "https://User:SeCrEt@example.com:8443/Path;V=2?Token=AbC",
        )

    def test_malformed_urls_do_not_abort_scan(self):
        for url in ["http://[broken", "https://example.com:invalid/", "javascript:alert(1)", "https://exa mple.com/", "https://example.com/\x00", "https://www.bing.com/ck/a?u=a1!!invalid"]:
            with self.subTest(url=url):
                self.assertIsNone(search.unwrap_result_url(url))

    def test_parser_retains_bing_result_context_after_nested_li(self):
        parser = search.LinkParser()
        parser.feed('<li class="b_algo"><ul><li>nested</li></ul><a href="https://example.com/">result</a></li><li><a href="https://noise.example/">noise</a></li>')
        self.assertEqual(parser.result_links, ["https://example.com/"])

    def test_query_operators_are_not_quoted_as_a_phrase(self):
        self.assertEqual(search.search_queries("public archive"), ["public archive", '"public archive"'])
        self.assertEqual(search.search_queries("site:example.com filetype:pdf"), ["site:example.com filetype:pdf"])
        self.assertEqual(search.search_queries('"public archive"'), ['"public archive"'])


class SearchTests(unittest.TestCase):
    def run_search(self, opener, **options):
        arguments = dict(max_results=10, timeout=1, extra_pages=0, limiter=NoWaitLimiter())
        arguments.update(options)
        with patch.object(search, "urlopen", side_effect=opener):
            return search.search_keyword("archive", **arguments)

    def test_region_is_sent_to_both_providers(self):
        requests = []
        def opener(request, **kwargs):
            requests.append(request.full_url)
            return Response(result_html("https://example.com/"))
        result = self.run_search(opener, region="ID", language="id-ID", market="id")
        bing, ddg = [parse_qs(urlparse(url).query) for url in requests]
        self.assertEqual(bing["cc"], ["id"])
        self.assertEqual(bing["setlang"], ["id-ID"])
        self.assertEqual(ddg["kl"], ["id-id"])
        self.assertEqual(result.status, "success")
        self.assertEqual({r.engine for r in result.records}, {"bing", "duckduckgo"})
        self.assertEqual({r.region for r in result.records}, {"ID"})
        self.assertTrue(all(r.found_at for r in result.records))

    def test_engine_selection_does_not_request_the_other_provider(self):
        requests = []
        def opener(request, **kwargs):
            requests.append(request.full_url)
            return Response(result_html("https://www.example.com/"))
        result = self.run_search(opener, engines=("bing",))
        self.assertEqual(result.requests, 1)
        self.assertEqual({record.engine for record in result.records}, {"bing"})
        self.assertTrue(all(urlparse(url).hostname == "www.bing.com" for url in requests))
        for invalid in [[], "bing", ["unknown"]]:
            with self.subTest(engines=invalid), self.assertRaises(ValueError):
                self.run_search(opener, engines=invalid)

    def test_completed_pages_are_not_requested_or_checkpointed_again(self):
        requests, pages = [], []
        def opener(request, **kwargs):
            requests.append(request.full_url)
            return Response(result_html("https://example.com/"))
        outcome = self.run_search(
            opener, extra_pages=1, completed_pages={
                ("bing", "archive", 1), ("duckduckgo", "archive", 1),
                ("bing", "archive", 2),
            }, on_page=pages.append,
        )
        self.assertEqual(outcome.requests, 1)
        self.assertEqual(outcome.status, "success")
        self.assertEqual([(page.engine, page.query, page.page, page.status) for page in pages],
                         [("duckduckgo", "archive", 2, "success")])
        self.assertEqual(parse_qs(urlparse(requests[0]).query)["s"], ["10"])

    def test_every_successful_page_is_emitted_before_aggregate_finishes(self):
        pages = []
        def opener(request, **kwargs):
            self.assertEqual(len(pages), len(requests))
            requests.append(request.full_url)
            return Response(result_html("https://example.com/one", "https://example.com/two"))
        requests = []
        outcome = self.run_search(opener, max_results=1, extra_pages=1, on_page=pages.append)
        self.assertEqual(len(pages), 4)
        self.assertTrue(all(page.requests == 1 and page.status == "success" for page in pages))
        # Checkpoint consumers enforce their stable job cap after each page.
        self.assertTrue(all(len(page.records) == 2 for page in pages))
        self.assertEqual(len({record.url for record in outcome.records}), 1)

    def test_failed_page_is_reported_separately_from_successful_page(self):
        pages = []
        def opener(request, **kwargs):
            if "bing.com" in request.full_url:
                raise HTTPError(request.full_url, 503, "Unavailable", Message(), io.BytesIO())
            return Response(result_html("https://example.com/"))
        outcome = self.run_search(opener, on_page=pages.append)
        self.assertEqual(outcome.status, "partial")
        self.assertEqual([(page.engine, page.status, page.requests, page.failed_requests) for page in pages],
                         [("bing", "failed", 3, 3), ("duckduckgo", "success", 1, 0)])

    def test_successful_checkpoints_need_no_budget_and_emit_no_empty_updates(self):
        pages = []
        with search.ScanController(request_budget=1) as controller:
            outcome = self.run_search(
                lambda request, **kwargs: self.fail("completed page was requested"),
                engines=("bing",), completed_pages={("bing", "archive", 1)},
                controller=controller, on_page=pages.append,
            )
            self.assertEqual(outcome.status, "success")
            self.assertEqual(controller.requests, 0)
            self.assertIsNone(controller.reason)
        self.assertEqual(pages, [])

    def test_request_budget_counts_retries_and_checkpoints_the_interrupted_page(self):
        pages = []
        def opener(request, **kwargs):
            raise HTTPError(request.full_url, 429, "Too Many Requests", Message(), io.BytesIO())
        with search.ScanController(request_budget=1) as controller:
            outcome = self.run_search(opener, controller=controller, on_page=pages.append)
            self.assertEqual(controller.reason, "request_budget")
            self.assertEqual(controller.requests, 1)
        self.assertTrue(outcome.interrupted)
        self.assertEqual(outcome.requests, 1)
        self.assertEqual([(page.status, page.requests, page.failed_requests) for page in pages],
                         [("interrupted", 1, 1)])
        self.assertEqual(pages[0].errors[0]["type"], "request_budget")

    def test_exact_budget_allows_the_last_planned_request_to_succeed(self):
        with search.ScanController(request_budget=1) as controller:
            outcome = self.run_search(lambda request, **kwargs: Response("<html>No results</html>"),
                                      engines=("bing",), controller=controller)
            self.assertEqual(outcome.status, "success")
            self.assertEqual(controller.requests, 1)
            self.assertIsNone(controller.reason)

    def test_exhausted_request_budget_does_not_wait_for_retry_after(self):
        def opener(request, **kwargs):
            raise HTTPError(request.full_url, 429, "Too Many Requests",
                            {"Retry-After": "120"}, io.BytesIO())
        start = time.monotonic()
        with search.ScanController(request_budget=1) as controller:
            outcome = self.run_search(opener, limiter=search.RateLimiter(0), controller=controller)
            self.assertEqual(controller.reason, "request_budget")
        self.assertTrue(outcome.interrupted)
        self.assertEqual(outcome.requests, 1)
        self.assertLess(time.monotonic() - start, 1)

    def test_deadline_shortens_request_timeout_and_interrupts_retry_cooldown(self):
        limiter = search.RateLimiter(0)
        observed_timeouts = []
        def opener(request, **kwargs):
            observed_timeouts.append(kwargs["timeout"])
            raise HTTPError(request.full_url, 429, "Too Many Requests", Message(), io.BytesIO())
        start = time.monotonic()
        with search.ScanController(max_duration=0.06) as controller:
            outcome = self.run_search(opener, timeout=15, limiter=limiter, controller=controller)
            self.assertEqual(controller.reason, "max_duration")
        self.assertTrue(outcome.interrupted)
        self.assertEqual(outcome.requests, 1)
        self.assertLess(observed_timeouts[0], 0.1)
        self.assertLess(time.monotonic() - start, 1)

    def test_ddg_region_codes_and_fallbacks_are_explicit(self):
        self.assertEqual(search.duckduckgo_region("UK"), "uk-en")
        self.assertEqual(search.duckduckgo_region("gb"), "uk-en")
        self.assertEqual(search.duckduckgo_region("TW"), "tw-tzh")
        self.assertEqual(search.duckduckgo_region("TH"), "th-en")
        self.assertEqual(search.duckduckgo_region("AE"), "wt-wt")
        self.assertEqual(set(search.DDG_REGION_FALLBACKS), {"SA", "EG", "AE"})
        self.assertEqual(set(search.DDG_REGIONS) | set(search.DDG_REGION_FALLBACKS), set(search.SEARCH_REGIONS))

    def test_partial_provider_failure_is_reported(self):
        def opener(request, **kwargs):
            if "bing.com" in request.full_url:
                raise HTTPError(request.full_url, 429, "Too Many Requests", Message(), io.BytesIO())
            return Response(result_html("https://example.com/"))
        result = self.run_search(opener)
        self.assertEqual(result.status, "partial")
        self.assertEqual(result.requests, 4)
        self.assertEqual(result.failed_requests, 3)
        self.assertEqual(result.errors[0]["engine"], "bing")
        self.assertEqual(result.errors[0]["status_code"], 429)
        self.assertEqual(len(result.records), 1)

    def test_retry_after_applies_to_shared_limiter_and_successful_retry_is_success(self):
        limiter = NoWaitLimiter()
        calls = 0
        def opener(request, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                headers = Message()
                headers["Retry-After"] = "9"
                raise HTTPError(request.full_url, 429, "Too Many Requests", headers, io.BytesIO())
            return Response("")
        result = self.run_search(opener, limiter=limiter)
        self.assertEqual(result.status, "success")
        self.assertEqual(result.requests, 3)
        self.assertEqual(result.failed_requests, 1)
        self.assertEqual(limiter.calls, ["bing", "bing", "duckduckgo"])
        self.assertEqual(limiter.pauses[0], ("bing", 9))

    def test_retry_after_date_and_invalid_values(self):
        date = datetime.now(timezone.utc) + timedelta(seconds=30)
        headers = Message()
        headers["Retry-After"] = format_datetime(date)
        self.assertGreater(search._retry_after(headers), 28)
        for invalid in ["not-a-date", "nan", "-1", "inf"]:
            self.assertEqual(search._retry_after({"Retry-After": invalid}), 0)

    def test_filters_apply_before_result_cap_and_keep_provenance(self):
        def opener(request, **kwargs):
            return Response(result_html(
                "https://noise.example/a.txt", "https://example.com/one.pdf",
                "https://example.com/two.pdf", "https://example.com/three.pdf",
            ))
        result = self.run_search(opener, max_results=2, url_filter=lambda url: url.endswith(".pdf"))
        self.assertEqual({r.url for r in result.records}, {"https://example.com/one.pdf", "https://example.com/two.pdf"})
        self.assertEqual(len(result.records), 4)

    def test_extra_pages_are_searched_and_selected_across_offsets(self):
        pages = []
        def opener(request, **kwargs):
            params = parse_qs(urlparse(request.full_url).query)
            offset = int(params.get("s", [int(params.get("first", [1])[0]) - 1])[0])
            pages.append(offset)
            return Response(result_html(f"https://example.com/{offset}-a", f"https://example.com/{offset}-b"))
        result = self.run_search(opener, max_results=2, extra_pages=1)
        self.assertEqual(pages, [0, 0, 10, 10])
        self.assertEqual({r.url for r in result.records}, {"https://example.com/0-a", "https://example.com/10-a"})

    def test_captcha_is_failure_while_valid_empty_page_is_success(self):
        result = self.run_search(lambda request, **kwargs: Response('<form id="challenge-form">verify</form>'))
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.failed_requests, 2)
        empty = self.run_search(lambda request, **kwargs: Response("<html>No results</html>"))
        self.assertEqual(empty.status, "success")
        self.assertEqual(empty.records, [])

    def test_search_result_about_captcha_is_not_a_challenge(self):
        body = result_html("https://example.com/captcha") + "<p>please verify you are a human, anomaly.js</p>"
        result = self.run_search(lambda request, **kwargs: Response(body))
        self.assertEqual(result.status, "success")
        self.assertEqual(len(result.records), 2)

    def test_parser_failures_are_failed_requests(self):
        with patch.object(search.LinkParser, "feed", side_effect=ValueError("bad HTML")):
            result = self.run_search(lambda request, **kwargs: Response("broken"))
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.failed_requests, 2)
        self.assertEqual(result.successful_requests, 0)

    def test_connection_failure_is_reported_for_both_providers(self):
        result = self.run_search(lambda request, **kwargs: (_ for _ in ()).throw(URLError("offline")))
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.requests, 6)
        self.assertEqual(result.failed_requests, 6)
        self.assertEqual(len(result.errors), 2)

    def test_cancellation_preserves_partial_records_and_never_reports_success(self):
        stop = threading.Event()
        def opener(request, **kwargs):
            stop.set()
            return Response(result_html("https://example.com/"))
        result = self.run_search(opener, stop_event=stop)
        self.assertTrue(result.interrupted)
        self.assertEqual(result.status, "partial")
        self.assertEqual(result.requests, 1)
        self.assertEqual(len(result.records), 1)


class RateLimiterTests(unittest.TestCase):
    def test_threads_share_spacing_for_same_engine(self):
        limiter = search.RateLimiter(0.025)
        times = []
        def take_slot(_):
            self.assertTrue(limiter.acquire("bing"))
            times.append(time.monotonic())
        with ThreadPoolExecutor(max_workers=4) as workers:
            list(workers.map(take_slot, range(4)))
        times.sort()
        self.assertTrue(all(b - a >= 0.020 for a, b in zip(times, times[1:])))

    def test_cancellation_interrupts_provider_cooldown(self):
        limiter = search.RateLimiter(0)
        limiter.defer("bing", 120)
        stop = threading.Event()
        stop.set()
        self.assertFalse(limiter.acquire("bing", stop))
        self.assertTrue(limiter.acquire("duckduckgo", threading.Event()))

    def test_invalid_delay_is_rejected(self):
        for delay in [-1, float("nan"), float("inf")]:
            with self.assertRaises(ValueError):
                search.RateLimiter(delay)


class ScanControllerTests(unittest.TestCase):
    def test_request_budget_is_atomic_across_workers(self):
        with search.ScanController(request_budget=7) as controller:
            with ThreadPoolExecutor(max_workers=8) as workers:
                granted = list(workers.map(lambda _: controller.acquire_request(), range(40)))
            self.assertEqual(sum(granted), 7)
            self.assertEqual(controller.requests, 7)
            self.assertEqual(controller.reason, "request_budget")
            self.assertTrue(controller.stop_event.is_set())

    def test_budget_limits_actual_http_attempts_across_search_workers(self):
        calls = []
        guard = threading.Lock()
        def opener(request, **kwargs):
            with guard:
                calls.append(request.full_url)
            return Response(result_html("https://example.com/"))
        with search.ScanController(request_budget=3) as controller, patch.object(search, "urlopen", side_effect=opener):
            with ThreadPoolExecutor(max_workers=4) as workers:
                outcomes = list(workers.map(lambda word: search.search_keyword(
                    word, 5, 1, extra_pages=0, controller=controller),
                    ["one", "two", "three", "four"]))
            self.assertEqual(controller.requests, 3)
        self.assertEqual(len(calls), 3)
        self.assertEqual(sum(outcome.requests for outcome in outcomes), 3)
        self.assertTrue(any(outcome.interrupted for outcome in outcomes))

    def test_external_stop_is_not_reported_as_a_budget_limit(self):
        stop = threading.Event()
        with search.ScanController(request_budget=1, stop_event=stop) as controller:
            stop.set()
            self.assertFalse(controller.check())
            self.assertFalse(controller.acquire_request())
            self.assertEqual(controller.requests, 0)
            self.assertIsNone(controller.reason)

    def test_invalid_limits_are_rejected(self):
        for budget in [0, -1, 1.5, True]:
            with self.subTest(budget=budget), self.assertRaises(ValueError):
                search.ScanController(request_budget=budget)
        for duration in [0, -1, float("nan"), float("inf")]:
            with self.subTest(duration=duration), self.assertRaises(ValueError):
                search.ScanController(max_duration=duration)


class DNSTests(unittest.TestCase):
    def test_dns_can_return_a_and_aaaa_without_resolving_the_apex(self):
        completed = subprocess.CompletedProcess([], 0, '{"addresses": ["2001:db8::20", "192.0.2.3", "2001:db8::1", "2001:db8::1"]}')
        with patch.object(search.subprocess, "run", return_value=completed) as run:
            ips, error = search.resolve_domain("www.example.com", 1, ipv6=True)
        self.assertEqual(ips, ["192.0.2.3", "2001:db8::1", "2001:db8::20"])
        self.assertIsNone(error)
        self.assertEqual(run.call_args.args[0][-2:], ["dual", "www.example.com"])
        with patch.object(search.subprocess, "run", return_value=completed):
            self.assertEqual(search.resolve_domain("www.example.com", 1), (["192.0.2.3"], None))

    def test_dns_timeout_does_not_change_global_socket_timeout(self):
        before = socket.getdefaulttimeout()
        with patch.object(search.subprocess, "run", side_effect=subprocess.TimeoutExpired("dns", 1)) as run:
            addresses, error = search.resolve_domain("example.com", 1)
        self.assertEqual(addresses, [])
        self.assertEqual(error, "DNS timed out after 1 seconds")
        self.assertEqual(socket.getdefaulttimeout(), before)
        self.assertEqual(run.call_args.kwargs["timeout"], 1)
        self.assertEqual(run.call_args.args[0][-1], "example.com")

    def test_dns_uses_unique_sorted_ipv4_and_preserves_literal_ipv6(self):
        completed = subprocess.CompletedProcess([], 0, '{"addresses": ["192.0.2.20", "192.0.2.3", "192.0.2.3"]}')
        with patch.object(search.subprocess, "run", return_value=completed):
            self.assertEqual(search.resolve_domain("example.com", 1), (["192.0.2.3", "192.0.2.20"], None))
        with patch.object(search.subprocess, "run") as run:
            self.assertEqual(search.resolve_domain("2001:db8::1", 1), (["2001:db8::1"], None))
            run.assert_not_called()

    def test_dns_errors_are_visible(self):
        completed = subprocess.CompletedProcess([], 0, '{"error": "Name or service not known"}')
        with patch.object(search.subprocess, "run", return_value=completed):
            addresses, error = search.resolve_domain("missing.invalid", 1)
        self.assertEqual(addresses, [])
        self.assertEqual(error, "Name or service not known")


if __name__ == "__main__":
    unittest.main()
