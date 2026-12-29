#!/usr/bin/env python3
"""Lane B check: what the real chain produced against what the simulated Assessor must have produced.

For every agent of the bench the expected outcome of each control is computed here, independently of the bridge, from the
synthetic benchmark (make_bench.py) and the outcome rule of Assessor-CLI.sh. Then it is compared with
  1. the results file the bridge flattened on the agent,
  2. the SCA numbers the real Wazuh manager holds (API /sca/<id>).
usage: verify.py [--master realsvc] [--exclude N.N.N,...] [--only name,...]
Exit status 0 only if every comparison is equal.
"""
import argparse
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import make_bench  # noqa: E402

AGENTS = {  # name: (container, benchmark key as the bridge makes it, benchmark name in make_bench, profile)
    "rhel7-01": ("ag-rhel7-01", "rhel7", "Red_Hat_Enterprise_Linux_7"),
    "rhel8-01": ("ag-rhel8-01", "rhel8", "Red_Hat_Enterprise_Linux_8"),
    "rhel9-01": ("ag-rhel9-01", "rhel9_v2_0_0", "Red_Hat_Enterprise_Linux_9"),
    "deb11-01": ("ag-deb11-01", "debian_linux_11_v2_0_0", "Debian_Linux_11"),
    "deb12-01": ("ag-deb12-01", "debian12", "Debian_Linux_12"),
}


def sh(container, cmd):
    return subprocess.run(["docker", "exec", container, "bash", "-c", cmd], capture_output=True, text=True).stdout


def outcome(host, num):
    n = sum(ord(c) for c in "%s:%s" % (host, num)) % 10
    return "fail" if n <= 1 else "notapplicable" if n == 2 else "pass"


def expected(host, excluded):
    """{rule number: result} that the Assessor reports for the Level 1 profile, minus the excluded controls."""
    out = {}
    for g, title, num, rtitle, manual, level2 in make_bench.rules():
        if level2 or num in excluded:
            continue
        out[num] = "notchecked" if manual else outcome(host, num)
    return out


def sca_expected(res):
    automated = {k: v for k, v in res.items() if v != "notchecked"}
    p = sum(1 for v in automated.values() if v == "pass")
    f = len(automated) - p          # the policy counts as passed only a ":pass" line: the rest fails
    return p, f, (100 * p // (p + f) if p + f else None)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--master", default="realsvc")
    ap.add_argument("--exclude", default="")
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    excluded = set(x for x in a.exclude.split(",") if x)
    token = sh(a.master, "printf 'user = \"wazuh:wazuh\"\\n' | curl -sk --noproxy '*' -K - -X POST 'https://127.0.0.1:55000/security/user/authenticate?raw=true'").strip()
    agents = json.loads(sh(a.master, "curl -sk --noproxy '*' -H 'Authorization: Bearer %s' 'https://127.0.0.1:55000/agents?select=id,name&limit=100'" % token))["data"]["affected_items"]
    ids = {x["name"]: x["id"] for x in agents}
    bad = 0
    for host, (container, key, _name) in AGENTS.items():
        if a.only and host not in a.only.split(","):
            continue
        exp = expected(host, excluded)
        flat = sh(container, "cat /var/lib/wazuh-ciscat/reports-cache/%s/*/results.txt 2>/dev/null" % key)
        got = dict(l.split(":", 1) for l in flat.split() if ":" in l)
        if not got:
            print("SKIP  %-9s no results file on the agent (not assessed yet)" % host)
            continue
        same = got == exp
        diff = sorted(set(got.items()) ^ set(exp.items()))[:3]
        print("%s %-9s results file: %d expected, %d found%s" % ("OK   " if same else "FAIL ", host, len(exp), len(got), "" if same else "; differences e.g. %s" % diff))
        bad += 0 if same else 1
        p, f, score = sca_expected(exp)
        sca = json.loads(sh(a.master, "curl -sk --noproxy '*' -H 'Authorization: Bearer %s' 'https://127.0.0.1:55000/sca/%s'" % (token, ids.get(host, "999"))))["data"]["affected_items"]
        pol = [s for s in sca if s.get("policy_id", "").startswith("cis_") and "tailored" in s.get("policy_id", "")]
        if not pol:
            print("FAIL  %-9s the manager holds no CIS-CAT policy for this agent" % host)
            bad += 1
            continue
        s = pol[0]
        ok = (s["pass"], s["fail"], s["score"]) == (p, f, score)
        print("%s %-9s manager SCA: pass %s fail %s score %s%% (expected %s/%s/%s%%) policy %s" % ("OK   " if ok else "FAIL ", host, s["pass"], s["fail"], s["score"], p, f, score, s["policy_id"]))
        bad += 0 if ok else 1
    print("RESULT:", "ALL EQUAL" if not bad else "%d DIFFERENCE(S)" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
