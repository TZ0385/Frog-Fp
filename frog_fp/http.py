#!/usr/bin/env python3
# coding: utf-8

from __future__ import print_function

import threading

import requests

from .compat import normalize_response

try:
    from requests.packages import urllib3
    urllib3.disable_warnings()
except Exception:
    pass


class HttpClient(object):
    def __init__(self, timeout=5, proxies=None, verify=False, pool_size=100):
        self.timeout = timeout
        self.proxies = proxies or {}
        self.verify = verify
        self.pool_size = int(pool_size or 100)
        self.local = threading.local()

    def _session(self):
        session = getattr(self.local, "session", None)
        if session is None:
            session = requests.Session()
            adapter = requests.adapters.HTTPAdapter(
                pool_connections=self.pool_size,
                pool_maxsize=self.pool_size,
                max_retries=0,
            )
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            self.local.session = session
        return session

    def request(self, method, url, headers=None, cookies=None, data=None, allow_redirects=True):
        try:
            response = self._session().request(
                method=method,
                url=url,
                headers=headers or {},
                cookies=cookies or {},
                data=data or None,
                timeout=self.timeout,
                verify=self.verify,
                allow_redirects=allow_redirects,
                proxies=self.proxies,
            )
            return normalize_response(response), None
        except requests.RequestException as exc:
            return None, exc

