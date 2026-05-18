#!/usr/bin/env python3
# coding: utf-8

from __future__ import print_function

import argparse
import os
import sys

import config
from core import banner, ffuf, hb, rad

from .compat import require_python3, unique_list
from .fingerprints import load_fingerprints
from .scanner import FingerprintScanner


BINARIES = {
    "linux": ("hb_linux", "rad_linux", "ffuf_linux"),
    "win": ("hb_win.exe", "rad_win.exe", "ffuf_win.exe"),
}


def select_bins(system_name):
    system_name = (system_name or "").lower()
    if system_name not in BINARIES:
        raise ValueError("system must be linux or win")
    return BINARIES[system_name]


def read_targets(path):
    targets = []
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            item = line.strip()
            if not item or item.startswith("#"):
                continue
            targets.append(item.rstrip("/"))
    return unique_list(targets)


def ensure_dirs():
    for path in ("tmp", os.path.join("tmp", "history")):
        if not os.path.isdir(path):
            os.makedirs(path)


def print_fingerprints(rules, errors):
    print("fingerprint list:\n")
    for rule in rules:
        print("    ", os.path.basename(rule.source))
    print("\ntotal:", len(rules), "yaml files")
    if errors:
        print("\nskipped invalid fingerprint files:")
        for path, error in errors:
            print("    %s: %s" % (path, error))
    print("")


def cleanup_tmp():
    for path in ("tmp/rad_output.json", "tmp/hb_output.txt", "tmp/fuzz_tmp.csv"):
        try:
            os.remove(path)
        except OSError:
            pass


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Frog-Fp batch fingerprint scanner")
    parser.add_argument("os", choices=["win", "linux"], help="runtime binary set")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-tL", help="url list")
    group.add_argument("-dL", help="domain/ip/cidr list")
    parser.add_argument("--fingerprint-dir", default="fingerprint", help="fingerprint yaml directory")
    parser.add_argument("--output", default="fp_results.txt", help="result output file")
    parser.add_argument("--only-basic", action="store_true", help="override config.only_basic=True")
    return parser.parse_args(argv)


def main(argv=None):
    require_python3()
    argv = sys.argv[1:] if argv is None else argv
    args = parse_args(argv)
    ensure_dirs()
    banner.banner()

    hb_bin, rad_bin, ffuf_bin = select_bins(args.os)
    config.output = args.output
    if args.only_basic:
        config.only_basic = True

    rules, errors = load_fingerprints(args.fingerprint_dir)
    print_fingerprints(rules, errors)
    if not rules:
        print("no valid fingerprint files loaded")
        return 1

    if args.tL:
        targets_file = args.tL
    else:
        hb.hb_scan(hb_bin, args.dL)
        targets_file = "tmp/hb_output.txt"

    targets = read_targets(targets_file)
    scanner = FingerprintScanner(rules, config)

    if getattr(config, "only_basic", False):
        print("only_basic == True 仅进行基础扫描\n")

    basic_results = scanner.scan_targets(targets, label="Basic scanning")
    print("Basic Scan Finished\n")

    unmatched = [target for target, result in basic_results.items() if not result]
    if getattr(config, "only_basic", False) or not unmatched:
        cleanup_tmp()
        return 0

    print("Start Crawling&Deepscan %s urls..." % len(unmatched))
    for target in unmatched:
        crawler_results = []
        if getattr(config, "deep_crawl", False):
            crawler_results.extend(rad.rad_crawler(rad_bin, target))
        crawler_results.extend(ffuf.ffuf_dir(ffuf_bin, target))
        crawler_results = unique_list(crawler_results)
        print(len(crawler_results), "crawling results in ./tmp/history/")
        if crawler_results:
            scanner.scan_targets(crawler_results, label="Deep scanning")

    print("\nCrawling&Deepscan All Finished\n")
    cleanup_tmp()
    return 0


if __name__ == "__main__":
    sys.exit(main())

