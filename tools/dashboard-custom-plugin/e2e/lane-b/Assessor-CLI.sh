#!/bin/sh
# SIMULATED CIS-CAT Pro Assessor for the lane B test bench. It is NOT CIS-CAT Pro: it reads the tailored XCCDF the
# bridge gives it and writes an ARF report with outcomes that are a pure function of the host name and the rule
# number, so a test can compute the expected result independently:
#   n = sum of the character codes of "<hostname>:<rule number>"
#   n % 10 in (0,1) -> fail, n % 10 == 2 -> notapplicable, anything else -> pass; a rule without a check is notchecked
# usage (as the bridge calls it): Assessor-CLI.sh -b benchmarks/<file> -p "<profile title>" -nts
cd "$(dirname "$0")" || exit 2
BENCH= PROFILE=
while [ $# -gt 0 ]; do
    case "$1" in
        -b) BENCH=$2; shift 2 ;;
        -p) PROFILE=$2; shift 2 ;;
        *) shift ;;
    esac
done
echo "CIS-CAT Pro Assessor v4.67.0 (SIMULATED for tests)"
[ -f "$BENCH" ] || { echo "benchmark not found: $BENCH"; exit 1; }
[ -d license ] && ls license/* >/dev/null 2>&1 || { echo "no license"; exit 3; }
mkdir -p reports
HOST=${SIM_HOSTNAME:-$(cat /etc/sim-hostname 2>/dev/null || hostname)}
STAMP=$(date +%Y%m%d%H%M%S)
OUT="reports/${HOST}-${STAMP}-ARF.xml"
awk -v host="$HOST" -v profile="$PROFILE" '
function code(c,   chars) { chars = " !\"#$%&'"'"'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"; return index(chars, c) + 31 }
function outcome(num,   s, i, n) { s = host ":" num; n = 0; for (i = 1; i <= length(s); i++) n += code(substr(s, i, 1)); n = n % 10; if (n <= 1) return "fail"; if (n == 2) return "notapplicable"; return "pass" }
BEGIN { RS = "<"; inprof = 0; want = 0 }
{
    tag = $0; sub(/[ \t\r\n>\/].*/, "", tag)
    if (tag == "Profile") { inprof = 1; want = 0 }
    else if (tag == "title" && inprof && !want) { t = $0; sub(/^[^>]*>/, "", t); gsub(/[\r\n]+$/, "", t); if (t == profile) want = 1 }
    else if (tag == "select" && inprof && want) { if ($0 ~ /selected="true"/ && match($0, /idref="[^"]*"/)) sel[substr($0, RSTART + 7, RLENGTH - 8)] = 1 }
    else if ($0 ~ /^\/Profile/) { inprof = 0 }
    else if (tag == "Rule") { if (match($0, /id="[^"]*"/)) { cur = substr($0, RSTART + 4, RLENGTH - 5); order[++n] = cur; hascheck[cur] = 0 } }
    else if (tag == "check" && cur != "") hascheck[cur] = 1
}
END {
    print "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
    print "<arf:asset-report-collection xmlns:arf=\"http://scap.nist.gov/schema/asset-reporting-format/1.1\" xmlns:xccdf=\"http://checklists.nist.gov/xccdf/1.2\"><arf:reports><arf:report id=\"r1\"><arf:content><xccdf:TestResult id=\"t1\">"
    for (i = 1; i <= n; i++) {
        id = order[i]; if (!(id in sel)) continue
        num = id; sub(/^.*_rule_/, "", num); sub(/_.*$/, "", num)
        res = hascheck[id] ? outcome(num) : "notchecked"
        print "<xccdf:rule-result idref=\"" id "\"><xccdf:result>" res "</xccdf:result></xccdf:rule-result>"
    }
    print "</xccdf:TestResult></arf:content></arf:report></arf:reports></arf:asset-report-collection>"
}' "$BENCH" > "$OUT"
echo "Report: $OUT"
exit 0
