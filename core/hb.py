#!/usr/bin/env python3
# coding: utf-8

from __future__ import print_function

import os
import subprocess
import sys

import config


def hb_scan(hb_bin, file):
    if not os.path.isdir("tmp"):
        os.makedirs("tmp")
    output_path = "tmp/hb_output.txt"
    try:
        os.remove(output_path)
    except OSError:
        pass
    cmd = [
        "./hb/" + hb_bin,
        "-f", file,
        "-o", output_path,
        "-p", config.ports,
        "-random",
        "-redirect",
        "-timeout", str(config.hb_time),
        "-t", str(config.hb_t),
    ]
    try:
        print("Starting Port Scan")
        process = subprocess.Popen(cmd)
        process.communicate()
        if process.returncode not in (0, None):
            raise RuntimeError("hb exited with code %s" % process.returncode)
    except Exception as exc:
        print(exc)
        print("端口扫描出错，请检查输入文件以及hb文件夹内二进制文件")
        sys.exit(1)
    print("Port Scanning Finished\n")
    print(r"***************************************************************************************")
