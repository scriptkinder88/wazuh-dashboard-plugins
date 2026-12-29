#!/usr/bin/env python3
"""Synthetic CIS-style benchmarks for the lane B test bench (no CIS content: titles are generic).

usage: make_bench.py <outdir> [--rules N]

Writes, for every OS of the bench, the XCCDF and the OVAL and CPE companions the bridge expects, named like the
files CIS publishes (for example CIS_Red_Hat_Enterprise_Linux_9_Benchmark_v2.0.0-xccdf.xml) so that the bridge's
own discovery maps them to an OS entry. Rules are numbered N.N.N, about one in six is manual (no check), and the
profile "Level 1 - Server" selects most of them.
"""
import os
import sys

BENCHMARKS = [
    ("Red_Hat_Enterprise_Linux_7", "v3.1.2"),
    ("Red_Hat_Enterprise_Linux_8", "v3.0.0"),
    ("Red_Hat_Enterprise_Linux_9", "v2.0.0"),
    ("Debian_Linux_11", "v2.0.0"),
    ("Debian_Linux_12", "v1.1.0"),
]
P = "xccdf_org.cisecurity.benchmarks_profile_"
GROUPS = [
    ("1", "Initial Setup", 14), ("2", "Services", 10), ("3", "Network Configuration", 9), ("4", "Host Based Firewall", 6),
    ("5", "Access Control", 16), ("6", "Logging and Auditing", 12), ("7", "System Maintenance", 8),
]


def rule_id(num):
    return "xccdf_org.cisecurity.benchmarks_rule_%s_Rule_%s" % (num, num)


def rules():
    out = []
    for g, title, n in GROUPS:
        for i in range(1, n + 1):
            sub = (i - 1) // 4 + 1
            num = "%s.%d.%d" % (g, sub, i)
            manual = i % 6 == 0
            level2 = i % 7 == 0
            out.append((g, title, num, "Synthetic control %s of %s" % (num, title.lower()), manual, level2))
    return out


def xccdf(name, version):
    rs = rules()
    l1 = [r for r in rs if not r[5]]
    lines = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" xmlns:xhtml="http://www.w3.org/1999/xhtml" '
             'id="xccdf_org.cisecurity.benchmarks_benchmark_%s_%s">' % (version.lstrip("v"), name),
             "  <version>%s</version>" % version.lstrip("v"),
             "  <title>Synthetic %s Benchmark</title>" % name.replace("_", " ")]
    for pid, title, members in (("Level_1_-_Server", "Level 1 - Server", l1), ("Level_2_-_Server", "Level 2 - Server", rs)):
        lines.append('  <Profile id="%s%s"><title>%s</title>' % (P, pid, title))
        for r in rs:
            lines.append('    <select idref="%s" selected="%s"/>' % (rule_id(r[2]), "true" if r in members else "false"))
        lines.append("  </Profile>")
    cur = None
    for g, title, num, rtitle, manual, level2 in rs:
        if g != cur:
            if cur is not None:
                lines.append("  </Group>")
            lines.append('  <Group id="xccdf_org.cisecurity.benchmarks_group_%s_%s"><title>%s</title>' % (g, title.replace(" ", "_"), title))
            cur = g
        lines.append('    <Rule id="%s"><title>%s</title>' % (rule_id(num), rtitle))
        lines.append("      <description>Synthetic text for tests.</description>")
        if not manual:
            lines.append('      <check system="oval"><check-content-ref href="%s-oval.xml"/></check>' % "oval")
        lines.append("    </Rule>")
    lines.append("  </Group>")
    lines.append("</Benchmark>")
    return "\n".join(lines) + "\n"


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for name, version in BENCHMARKS:
        base = "CIS_%s_Benchmark_%s" % (name, version)
        with open(os.path.join(out, base + "-xccdf.xml"), "w") as f:
            f.write(xccdf(name, version))
        for suffix in ("-oval.xml", "-cpe-oval.xml", "-cpe-dictionary.xml"):
            with open(os.path.join(out, base + suffix), "w") as f:
                f.write('<?xml version="1.0" encoding="UTF-8"?>\n<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"/>\n')
    print("benchmarks written to", out)


if __name__ == "__main__":
    main()
