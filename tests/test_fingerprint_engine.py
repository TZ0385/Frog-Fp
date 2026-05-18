#!/usr/bin/env python3
# coding: utf-8

import os
import shutil
import tempfile
import unittest

from frog_fp.compat import SafeBytes
from frog_fp.fingerprints import load_fingerprints
from frog_fp.scanner import FingerprintScanner


class DummyConfig(object):
    timeout = 1
    threads = 4
    proxies = {}
    verify_tls = False
    output = os.devnull
    request_delay = 0
    delay_jitter = 0
    max_requests_per_target = 0
    stop_on_first_match = False
    randomize_fingerprints = False


class FakeResponse(object):
    def __init__(self, body, status=200, headers=None):
        self.status_code = status
        self.headers = headers or {}
        self.content = SafeBytes(body.encode("utf-8"))


class FakeHttpClient(object):
    def __init__(self, response):
        self.response = response
        self.calls = []

    def request(self, method, url, headers=None, cookies=None, data=None, allow_redirects=True):
        self.calls.append((method, url, tuple(sorted((headers or {}).items())), allow_redirects))
        return self.response, None


class FingerprintEngineTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmpdir)

    def write_rule(self, name, body):
        path = os.path.join(self.tmpdir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)
        return path

    def test_groups_identical_requests_for_multiple_rules(self):
        self.write_rule("fp-one-get.yml", """
name: fp-one-get
method: GET
path: ['/']
Header: ""
Cookie: ""
follow_redirects: True
expression: |
      'Grafana' in text
""")
        self.write_rule("fp-two-get.yml", """
name: fp-two-get
method: GET
path: ['/']
Header: ""
Cookie: ""
follow_redirects: True
matches:
  - type: title
    contains: Grafana
""")
        rules, errors = load_fingerprints(self.tmpdir)
        self.assertEqual(errors, [])
        client = FakeHttpClient(FakeResponse("<title>Grafana</title>"))
        scanner = FingerprintScanner(rules, DummyConfig(), http_client=client)
        results = scanner.scan_target("http://example.test/")
        self.assertEqual(len(results), 2)
        self.assertEqual(len(client.calls), 1)

    def test_safe_decode_and_text_variable_keep_legacy_expressions_working(self):
        self.write_rule("fp-legacy-get.yml", """
name: fp-legacy-get
method: GET
path: ['/']
Header: ""
Cookie: ""
follow_redirects: True
expression: |
      'Pulse' in text and '<title>' in r.content.decode()
""")
        rules, errors = load_fingerprints(self.tmpdir)
        self.assertEqual(errors, [])
        client = FakeHttpClient(FakeResponse("<title>Pulse</title>"))
        scanner = FingerprintScanner(rules, DummyConfig(), http_client=client)
        results = scanner.scan_target("example.test")
        self.assertEqual([r.name for r in results], ["fp-legacy-get"])

    def test_md5_rule(self):
        self.write_rule("fp-icon-md5.yml", """
name: fp-icon-md5
md5_path: ['/favicon.ico']
md5: ['5d41402abc4b2a76b9719d911017c592']
""")
        rules, errors = load_fingerprints(self.tmpdir)
        self.assertEqual(errors, [])
        client = FakeHttpClient(FakeResponse("hello"))
        scanner = FingerprintScanner(rules, DummyConfig(), http_client=client)
        results = scanner.scan_target("http://example.test")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].url, "http://example.test/favicon.ico")


if __name__ == "__main__":
    unittest.main()
