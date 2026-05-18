#!/usr/bin/env python3
# coding: utf-8

from __future__ import print_function

import random
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed

from .compat import join_url, normalize_url, unique_list
from .fingerprints import evaluate_check, iter_checks, request_signature, signature_to_request
from .http import HttpClient


class ScanResult(object):
    def __init__(self, name, url, source=""):
        self.name = name
        self.url = url
        self.source = source

    def line(self):
        return "%s: %s" % (self.name, self.url)


class ResultWriter(object):
    def __init__(self, path="fp_results.txt"):
        self.path = path
        self.lock = threading.Lock()

    def write(self, result):
        with self.lock:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(result.line())
                fh.write("\n")


class FingerprintScanner(object):
    def __init__(self, rules, config, http_client=None, writer=None):
        self.rules = list(rules)
        self.config = config
        threads = int(getattr(config, "threads", 100) or 100)
        self.http_client = http_client or HttpClient(
            timeout=getattr(config, "timeout", 5),
            proxies=getattr(config, "proxies", {}),
            verify=getattr(config, "verify_tls", False),
            pool_size=threads,
        )
        self.writer = writer or ResultWriter(getattr(config, "output", "fp_results.txt"))

    def _build_groups(self):
        groups = OrderedDict()
        for rule in self.rules:
            for check in iter_checks(rule):
                signature = request_signature(check)
                groups.setdefault(signature, []).append(check)
        items = list(groups.items())
        if getattr(self.config, "randomize_fingerprints", False):
            random.shuffle(items)
        return items

    def _sleep_between_requests(self):
        delay = float(getattr(self.config, "request_delay", 0) or 0)
        jitter = float(getattr(self.config, "delay_jitter", 0) or 0)
        if delay <= 0 and jitter <= 0:
            return
        wait_for = delay
        if jitter > 0:
            wait_for += random.uniform(0, jitter)
        time.sleep(wait_for)

    def scan_target(self, target):
        target = normalize_url(target)
        results = []
        seen = set()
        max_requests = int(getattr(self.config, "max_requests_per_target", 0) or 0)
        stop_on_first = bool(getattr(self.config, "stop_on_first_match", False))
        request_count = 0
        seen_rules = set()

        for signature, checks in self._build_groups():
            checks = [check for check in checks if check.rule.name not in seen_rules]
            if not checks:
                continue
            if max_requests and request_count >= max_requests:
                break
            request = signature_to_request(signature)
            url = join_url(target, request["path"])
            response, _ = self.http_client.request(
                request["method"],
                url,
                headers=request["headers"],
                cookies=request["cookies"],
                data=request["data"],
                allow_redirects=request["follow_redirects"],
            )
            request_count += 1
            if response is None:
                self._sleep_between_requests()
                continue

            for check in checks:
                if not evaluate_check(check, response):
                    continue
                key = (check.rule.name, url)
                if key in seen:
                    continue
                seen.add(key)
                result = ScanResult(check.rule.name, url, check.rule.source)
                results.append(result)
                seen_rules.add(check.rule.name)
                print("        " + result.line())
                self.writer.write(result)
                if stop_on_first:
                    return results
            self._sleep_between_requests()
        return results

    def scan_targets(self, targets, label="Scanning"):
        targets = unique_list([normalize_url(item) for item in targets if normalize_url(item)])
        print("%s %s urls..." % (label, len(targets)))
        results = OrderedDict((target, []) for target in targets)
        if not targets:
            return results

        workers = max(1, int(getattr(self.config, "threads", 100) or 100))
        workers = min(workers, len(targets))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            future_map = dict((pool.submit(self.scan_target, target), target) for target in targets)
            for future in as_completed(future_map):
                target = future_map[future]
                try:
                    results[target] = future.result()
                except Exception as exc:
                    print("        %s scan error: %s" % (target, exc))
                    results[target] = []
        return results
