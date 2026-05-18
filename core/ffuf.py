#!/usr/bin/env python3
# coding: utf-8

from __future__ import print_function

import csv
import os
import subprocess
import tempfile

import config


def ffuf_dir(ffuf_bin, url):
    print("fuzzing ", url)
    results = []
    if not os.path.isdir("tmp"):
        os.makedirs("tmp")
    fd, output_path = tempfile.mkstemp(prefix="ffuf_", suffix=".csv", dir="tmp")
    os.close(fd)
    cmd = [
        "./ffuf/" + ffuf_bin,
        "-u", url.rstrip("/") + "/FUZZ",
        "-timeout", str(config.fuzztime),
        "-ac",
        "-r",
        "-t", str(config.fuzz_t),
        "-s",
        "-recursion",
        "-recursion-depth", str(config.recursion),
        "-w", "ffuf/dict.txt",
        "-o", output_path,
        "-of", "csv",
    ]
    try:
        subprocess.check_output(cmd)
    except Exception as exc:
        print(exc)
        try:
            os.remove(output_path)
        except OSError:
            pass
        return results
    try:
        with open(output_path, "r", encoding="utf-8", errors="ignore") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                target = row.get("url") or row.get("URL") or row.get("input") or ""
                if target and target not in results:
                    results.append(target)
    finally:
        try:
            os.remove(output_path)
        except OSError:
            pass
    print("fuzz_results:", len(results))
    return results
