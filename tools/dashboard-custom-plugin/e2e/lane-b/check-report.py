#!/usr/bin/env python3
"""Compares a CIS-CAT report PDF of the lane B bench with the independently computed expectation.
usage: check-report.py <pdf> [--exclude N.N.N,...] [--exclude-os rhel9-01=1.1.1,1.1.2 ...]"""
import re, subprocess, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify
pdf = sys.argv[1]; excl = {}
for a in sys.argv[2:]:
    if "=" in a: h, r = a.split("=", 1); excl[h] = set(r.split(","))
txt = subprocess.run(["pdftotext", "-layout", pdf, "-"], capture_output=True, text=True).stdout
servers = {}
for l in txt.split("\n"):
    m = re.match(r"^\s*(\d{3})\s+(\S+)\s+(\d+%|-)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$", l)
    if m: servers[m.group(2)] = dict(id=m.group(1), score=None if m.group(3) == "-" else int(m.group(3)[:-1]), passed=int(m.group(4)), failed=int(m.group(5)), na=int(m.group(6)), controls=int(m.group(7)))
bad = 0
for host in verify.AGENTS:
    exp = verify.expected(host, excl.get(host, set())); p, f, score = verify.sca_expected(exp)
    got = servers.get(host)
    ok = bool(got) and (got["controls"], got["passed"], got["failed"], got["score"]) == (p + f, p, f, score)
    print("%s %-9s PDF row %s | expected controls %d passed %d failed %d score %s%%" % ("OK  " if ok else "FAIL", host, got, p + f, p, f, score)); bad += 0 if ok else 1
print("RESULT:", "ALL EQUAL" if not bad else "%d DIFFERENCE(S)" % bad); sys.exit(1 if bad else 0)
