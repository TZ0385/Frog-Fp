#!/usr/bin/env python3
# coding: utf-8

from frog_fp.fingerprints import parse_fingerprint_file


def get_yaml(yaml_file):
    rule = parse_fingerprint_file(yaml_file)
    if rule.is_md5:
        md5_path = [path for path, _ in rule.md5_pairs]
        md5 = [value for _, value in rule.md5_pairs]
        return rule.name, {}, rule.headers, False, "", "get", "", "", md5_path, md5
    return (
        rule.name,
        rule.cookies,
        rule.headers,
        rule.follow_redirects,
        rule.paths,
        rule.method.lower(),
        rule.expression,
        rule.data,
        [],
        [],
    )
