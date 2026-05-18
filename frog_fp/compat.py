#!/usr/bin/env python3
# coding: utf-8

from __future__ import print_function

import sys

try:
    from urllib.parse import urlsplit
except ImportError:  # pragma: no cover - Python 2 guard for clearer errors
    from urlparse import urlsplit


DEFAULT_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/85.0.4183.121 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
}


class SafeBytes(bytes):
    def decode(self, encoding="utf-8", errors="ignore"):
        return bytes.decode(self, encoding, errors)


def require_python3():
    if sys.version_info[0] < 3:
        raise RuntimeError("Frog-Fp requires Python 3.6+")


def ensure_text(value, encoding="utf-8"):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode(encoding, "ignore")
    return str(value)


def normalize_response(response):
    content = getattr(response, "content", b"")
    if isinstance(content, bytes) and not isinstance(content, SafeBytes):
        try:
            response._content = SafeBytes(content)
        except Exception:
            pass
    return response


def response_text(response):
    content = getattr(response, "content", b"")
    return ensure_text(content)


def normalize_url(url):
    url = ensure_text(url).strip()
    if not url:
        return ""
    if "://" not in url:
        url = "http://" + url
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return url.rstrip("/")
    if parts.path == "/":
        url = url[:-1]
    return url.rstrip("/")


def join_url(base, path):
    base = normalize_url(base)
    path = ensure_text(path).strip()
    if path in ("", "/"):
        return base
    if path.startswith("/"):
        return base.rstrip("/") + path
    return base.rstrip("/") + "/" + path


def unique_list(items):
    seen = set()
    result = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        result.append(item)
    return result

