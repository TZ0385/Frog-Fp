#!/usr/bin/env python3
# coding: utf-8

from __future__ import print_function

import os
import sys

from frog_fp.fingerprints import load_fingerprints


def main():
    rules, errors = load_fingerprints("fingerprint")
    print("+++++++++++++++++++++++++checking+++++++++++++++++++++++++")
    for rule in rules:
        print("checking -", os.path.basename(rule.source))
    for path, error in errors:
        print("error - %s: %s" % (path, error))
    print("\ntotal checked:", len(rules), "yaml files")
    print("+++++++++++++++++++++++++finished+++++++++++++++++++++++++")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
