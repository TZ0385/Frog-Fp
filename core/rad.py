#!/usr/bin/env python3
# coding: utf-8

from __future__ import print_function

import json
import os
import subprocess
import tempfile
import time

import config

try:
    import simplejson
except Exception:  # pragma: no cover
    simplejson = None


def gettime():
    return str(time.strftime("%m-%d_%H-%M-%S", time.localtime()))


def wFile(file, text):
    if not os.path.isdir("tmp/history"):
        os.makedirs("tmp/history")
    safe_name = file.replace(":", "_").replace("/", "_")
    path = os.path.join("tmp", "history", safe_name + "_" + gettime() + ".txt")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(text)
        fh.write("\n")


def _load_rad_json(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        content = fh.read().strip()
    if not content:
        return []
    loaders = [json.loads]
    if simplejson is not None:
        loaders.insert(0, simplejson.loads)
    for loader in loaders:
        try:
            return loader(content)
        except Exception:
            try:
                return loader(content + "]")
            except Exception:
                continue
    print("json解析失败")
    return []


def _expand_url(url):
    if "?" in url:
        url = url.split("?", 1)[0]
    if "://" not in url:
        return []
    scheme, rest = url.split("://", 1)
    parts = rest.split("/")
    host = parts[0]
    results = [scheme + "://" + host]
    current = results[0]
    for part in parts[1:4]:
        if not part:
            break
        current = current.rstrip("/") + "/" + part
        results.append(current)
    return results


def rad_crawler(rad_bin, target):
    results = []
    if not os.path.isdir("tmp"):
        os.makedirs("tmp")
    name = target.split("://", 1)[1].split("/", 1)[0] if "://" in target else target
    fd, output_path = tempfile.mkstemp(prefix="rad_", suffix=".json", dir="tmp")
    os.close(fd)
    try:
        os.remove(output_path)
    except OSError:
        pass
    cmd = ["./rad/" + rad_bin, "-t", target, "-json", output_path, "--no-banner", "-c", "rad/rad_config.yml"]
    print("\nCrawling " + target + "...")
    try:
        subprocess.check_output(cmd, timeout=config.crawler_timeout)
    except subprocess.TimeoutExpired:
        print("crawling timeout...")
    except Exception as exc:
        print(exc)
        try:
            os.remove(output_path)
        except OSError:
            pass
        return results

    if not os.path.exists(output_path):
        return results
    result_json = _load_rad_json(output_path)
    try:
        os.remove(output_path)
    except OSError:
        pass

    for item in result_json:
        try:
            url = item.get("URL", "")
        except AttributeError:
            continue
        for expanded in _expand_url(url):
            if expanded not in results:
                results.append(expanded)
    for url in results:
        wFile(name, url)
    return results
