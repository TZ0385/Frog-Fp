#!/usr/bin/env python3
# coding: utf-8

from __future__ import print_function

import hashlib
import os
import re

import yaml

from .compat import DEFAULT_HEADERS, normalize_response, response_text


class FingerprintError(Exception):
    pass


class Matcher(object):
    def __init__(self, location="body", contains=None, regex=None, equals=None, name=None,
                 case_sensitive=True, status=None):
        self.location = (location or "body").lower()
        self.contains = contains
        self.regex = regex
        self.equals = equals
        self.name = name
        self.case_sensitive = bool(case_sensitive)
        self.status = status


class FingerprintRule(object):
    def __init__(self, name, method="GET", paths=None, headers=None, cookies=None,
                 follow_redirects=True, expression="", data="", md5_pairs=None,
                 matchers=None, match_logic="any", source=""):
        self.name = name
        self.method = (method or "GET").upper()
        self.paths = paths or ["/"]
        self.headers = headers or dict(DEFAULT_HEADERS)
        self.cookies = cookies or {}
        self.follow_redirects = bool(follow_redirects)
        self.expression = (expression or "").strip()
        self.data = data or ""
        self.md5_pairs = md5_pairs or []
        self.matchers = matchers or []
        self.match_logic = (match_logic or "any").lower()
        self.source = source

    @property
    def is_md5(self):
        return bool(self.md5_pairs) or self.name.lower().endswith("-md5")

    @property
    def priority(self):
        score = 100
        if self.is_md5:
            score -= 40
        non_root_paths = [p for p in self.paths if p not in ("", "/")]
        score -= min(len(non_root_paths), 8)
        lname = self.name.lower()
        if "login" in lname or "upload" in lname:
            score += 20
        return score


class FingerprintCheck(object):
    def __init__(self, rule, path, expected_md5=None):
        self.rule = rule
        self.path = path
        self.expected_md5 = expected_md5


def _safe_load_yaml(path):
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh.read())
    if not isinstance(data, dict):
        raise FingerprintError("yaml root must be a mapping")
    return data


def _parse_cookies(raw):
    cookies = {}
    if raw in (None, "", {""}, {"": ""}):
        return cookies
    if not isinstance(raw, str):
        raise FingerprintError("Cookie must be a string")
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    for part in parts:
        if "=" not in part:
            raise FingerprintError("Cookie item must be key=value")
        key, value = part.split("=", 1)
        cookies[key.strip()] = value.strip()
    return cookies


def _parse_headers(raw):
    headers = dict(DEFAULT_HEADERS)
    if raw in (None, "", {""}, {"": ""}):
        return headers
    if not isinstance(raw, dict):
        raise FingerprintError("Header must be a mapping")
    for key, value in raw.items():
        headers[str(key)] = str(value)
    return headers


def _parse_paths(raw):
    if raw in (None, ""):
        return ["/"]
    if not isinstance(raw, list):
        raise FingerprintError("path must be a list")
    paths = []
    for item in raw:
        path = str(item).strip() or "/"
        if not path.startswith("/"):
            path = "/" + path
        paths.append(path)
    return paths or ["/"]


def _parse_md5_pairs(raw_data):
    md5_paths = raw_data.get("md5_path", [])
    md5_values = raw_data.get("md5", [])
    if not isinstance(md5_paths, list):
        raise FingerprintError("md5_path must be a list")
    if not isinstance(md5_values, list):
        raise FingerprintError("md5 must be a list")
    if len(md5_paths) != len(md5_values):
        raise FingerprintError("md5_path and md5 length mismatch")
    pairs = []
    for path, value in zip(md5_paths, md5_values):
        value = str(value).strip().lower()
        if not re.match(r"^[0-9a-f]{32}$", value):
            raise FingerprintError("invalid md5 value: %s" % value)
        path = str(path).strip() or "/"
        if not path.startswith("/"):
            path = "/" + path
        pairs.append((path, value))
    return pairs


def _parse_matchers(raw_data):
    matchers = []
    status = raw_data.get("status")
    if status not in (None, ""):
        if isinstance(status, list):
            values = [int(x) for x in status]
        else:
            values = [int(status)]
        matchers.append(Matcher(location="status", status=values))

    raw_matchers = raw_data.get("matches", [])
    if raw_matchers in (None, ""):
        raw_matchers = []
    if not isinstance(raw_matchers, list):
        raise FingerprintError("matches must be a list")
    for item in raw_matchers:
        if not isinstance(item, dict):
            raise FingerprintError("matcher item must be a mapping")
        matchers.append(Matcher(
            location=item.get("type") or item.get("location") or "body",
            contains=item.get("contains"),
            regex=item.get("regex"),
            equals=item.get("equals"),
            name=item.get("name"),
            case_sensitive=item.get("case_sensitive", True),
        ))
    return matchers


def parse_fingerprint_file(path):
    raw = _safe_load_yaml(path)
    name = raw.get("name")
    if not isinstance(name, str) or not name.startswith("fp-"):
        raise FingerprintError("name must be a string starting with fp-")

    if name.lower().endswith("-md5"):
        md5_pairs = _parse_md5_pairs(raw)
        return FingerprintRule(
            name=name,
            method="GET",
            paths=[p for p, _ in md5_pairs],
            headers=dict(DEFAULT_HEADERS),
            cookies={},
            follow_redirects=False,
            md5_pairs=md5_pairs,
            source=path,
        )

    method = str(raw.get("method", "GET")).upper()
    if method not in ("GET", "POST"):
        raise FingerprintError("method must be GET or POST")

    expression = raw.get("expression", "")
    if expression is None:
        expression = ""
    if not isinstance(expression, str):
        raise FingerprintError("expression must be a string")
    if expression.strip():
        try:
            compile(expression.strip(), path, "eval")
        except SyntaxError as exc:
            raise FingerprintError("expression syntax error: %s" % exc)

    matchers = _parse_matchers(raw)
    if not expression.strip() and not matchers:
        raise FingerprintError("expression or matches is required")

    data = raw.get("data", "")
    if data is None:
        data = ""
    if method == "POST" and not isinstance(data, str):
        raise FingerprintError("data must be a string")

    return FingerprintRule(
        name=name,
        method=method,
        paths=_parse_paths(raw.get("path", ["/"])),
        headers=_parse_headers(raw.get("Header", "")),
        cookies=_parse_cookies(raw.get("Cookie", "")),
        follow_redirects=bool(raw.get("follow_redirects", True)),
        expression=expression,
        data=data,
        matchers=matchers,
        match_logic=raw.get("logic", "any"),
        source=path,
    )


def load_fingerprints(directory):
    rules = []
    errors = []
    if not os.path.isdir(directory):
        return rules, [(directory, "fingerprint directory not found")]
    names = sorted(os.listdir(directory))
    for name in names:
        if not name.lower().endswith((".yml", ".yaml")):
            continue
        path = os.path.join(directory, name)
        try:
            rules.append(parse_fingerprint_file(path))
        except Exception as exc:
            errors.append((path, str(exc)))
    rules.sort(key=lambda item: (item.priority, item.name.lower()))
    return rules, errors


def iter_checks(rule):
    if rule.is_md5:
        for path, value in rule.md5_pairs:
            yield FingerprintCheck(rule, path, value)
        return
    for path in rule.paths:
        yield FingerprintCheck(rule, path)


def request_signature(check):
    rule = check.rule
    return (
        rule.method,
        check.path,
        tuple(sorted(rule.headers.items())),
        tuple(sorted(rule.cookies.items())),
        bool(rule.follow_redirects),
        rule.data or "",
    )


def signature_to_request(signature):
    method, path, headers, cookies, follow_redirects, data = signature
    return {
        "method": method,
        "path": path,
        "headers": dict(headers),
        "cookies": dict(cookies),
        "follow_redirects": follow_redirects,
        "data": data,
    }


def _match_value(matcher, value):
    if value is None:
        value = ""
    value = str(value)
    haystack = value if matcher.case_sensitive else value.lower()
    if matcher.equals is not None:
        needle = str(matcher.equals)
        needle = needle if matcher.case_sensitive else needle.lower()
        return haystack == needle
    if matcher.contains is not None:
        needle = str(matcher.contains)
        needle = needle if matcher.case_sensitive else needle.lower()
        return needle in haystack
    if matcher.regex is not None:
        flags = 0 if matcher.case_sensitive else re.I
        return re.search(str(matcher.regex), value, flags) is not None
    return False


def _evaluate_matcher(matcher, response):
    if matcher.location == "status":
        return int(getattr(response, "status_code", 0)) in matcher.status
    if matcher.location == "header":
        headers = getattr(response, "headers", {}) or {}
        if matcher.name:
            return _match_value(matcher, headers.get(matcher.name, ""))
        return _match_value(matcher, str(headers))
    if matcher.location == "body":
        return _match_value(matcher, response_text(response))
    if matcher.location == "title":
        text = response_text(response)
        found = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        return _match_value(matcher, found.group(1).strip() if found else "")
    return False


def _evaluate_matchers(rule, response):
    if not rule.matchers:
        return None
    values = [_evaluate_matcher(matcher, response) for matcher in rule.matchers]
    if rule.match_logic in ("all", "and"):
        return all(values)
    return any(values)


def _evaluate_expression(rule, response):
    if not rule.expression:
        return None
    text = response_text(response)
    safe_builtins = {
        "str": str,
        "len": len,
        "int": int,
        "bool": bool,
        "bytes": bytes,
        "all": all,
        "any": any,
        "min": min,
        "max": max,
        "sum": sum,
    }
    scope = {
        "r": response,
        "text": text,
        "body": text,
        "headers": getattr(response, "headers", {}),
        "status": getattr(response, "status_code", 0),
        "status_code": getattr(response, "status_code", 0),
        "re": re,
    }
    try:
        return bool(eval(rule.expression, {"__builtins__": safe_builtins}, scope))
    except Exception:
        return False


def evaluate_check(check, response):
    response = normalize_response(response)
    rule = check.rule
    if rule.is_md5:
        if int(getattr(response, "status_code", 0)) != 200:
            return False
        digest = hashlib.md5(getattr(response, "content", b"")).hexdigest()
        return digest.lower() == check.expected_md5

    structured = _evaluate_matchers(rule, response)
    expression = _evaluate_expression(rule, response)
    values = [value for value in (structured, expression) if value is not None]
    if not values:
        return False
    if rule.match_logic in ("all", "and"):
        return all(values)
    return any(values)
