#!/bin/bash
# usage: CT=realsvc upgrade-test.sh <from> <to>
# 1. clean install of <from> + the app, seed through the UI, inventory + content checks (states)  -> "before"
# 2. rpm -Uvh <to> over it (what dnf does), the app folder is NOT removed by the package
#    then: the installer is NOT rerun by the test; the dashboard is restarted by hand (as the operator does)
# 3. the app must still load, the seeded data must be recalled, an overwrite must work, inventory must have no lost control, content checks pass (states+alerts)
A=$1; B=$2; CT=${CT:-realsvc}; S=/opt/e2e-bench; LOG=$S/compat/upg-$A-to-$B.log
exec > >(tee $LOG) 2>&1
echo "== upgrade $A -> $B ($CT): $(date +%T)"
rpmget(){ local v=$1 r=/home/builder/wzpkg/wazuh-dashboard-$1-1.x86_64.rpm; [ -s "$r" ] || curl -fsSL --retry 3 -m 900 -o "$r.part" https://packages.wazuh.com/4.x/yum/wazuh-dashboard-$v-1.x86_64.rpm && mv "$r.part" "$r"; echo $r; }
RA=$(rpmget $A) || { echo "DOWNLOAD FAILED $A"; exit 1; }; RB=$(rpmget $B) || { echo "DOWNLOAD FAILED $B"; exit 1; }
NS="nsenter -t $(docker inspect $CT --format '{{.State.Pid}}') -n"
wait_dash(){ docker exec $CT bash -c 'for i in $(seq 1 60); do c=$(curl -K /tmp/curl.cfg -m5 -o /dev/null -w "%{http_code}" http://127.0.0.1:5601/api/status); [ "$c" = 200 ] && break; sleep 5; done; echo "dashboard http=$c"'; }
inst(){ docker cp "$1" $CT:/tmp/wd.rpm >/dev/null; docker exec $CT bash -c 'for i in $(seq 1 10); do curl -K /tmp/curl.cfg -s -m20 -X DELETE "https://127.0.0.1:9200/.kibana*" -o /dev/null; done; rpm -Uvh --oldpackage --nodeps --force /tmp/wd.rpm 2>&1 | tail -1; rm -f /tmp/wd.rpm; echo "installed: $(rpm -q wazuh-dashboard)"'; }
# ---- before ----
docker exec $CT bash -c 'systemctl stop wazuh-dashboard; rm -rf /usr/share/wazuh-dashboard/plugins/wazuhCustomTabs'
inst $RA; docker exec $CT systemctl start wazuh-dashboard; wait_dash
docker exec $CT bash -c 'bash /opt/wazuh-tools/install-advanced-tools.sh > /tmp/inst.out 2>&1; grep -E "^RESULT" /tmp/inst.out; rm -f /tmp/e2e-run/lists/ciscat-requests /tmp/e2e-run/lists/ciscat-schedule /tmp/e2e-run/lists/ciscat-targets; cp /tmp/ciscat-exclusions.sample /tmp/e2e-run/lists/ciscat-exclusions; bash /tmp/rs.sh >/dev/null 2>&1; systemctl restart wazuh-dashboard'; sleep 15; wait_dash
cd $S/idx5
timeout 600 $NS node seed-recall.js seed "$A" 2>&1 | grep -E '"ok":false|summary' | cut -c1-240
docker exec $CT bash -c 'systemctl restart wazuh-dashboard'; sleep 15; wait_dash
timeout 420 $NS node inventory.js "up-$A-before" $S/ft 2>&1 | cut -c1-300
docker exec $CT bash -c 'cat /tmp/e2e-run/lists/ciscat-exclusions /tmp/e2e-run/lists/ciscat-targets 2>/dev/null | md5sum | cut -c1-12' | sed 's/^/data fingerprint before: /'
# ---- upgrade ----
docker exec $CT systemctl stop wazuh-dashboard
inst $RB; docker exec $CT bash -c 'test -d /usr/share/wazuh-dashboard/plugins/wazuhCustomTabs && echo "app folder after the package upgrade: PRESENT" || echo "app folder after the package upgrade: MISSING"; ls /usr/share/wazuh-dashboard/plugins/wazuhCustomTabs/target/public/*.js >/dev/null 2>&1 && echo "app bundle: present" || echo "app bundle: MISSING"'
docker exec $CT systemctl start wazuh-dashboard; wait_dash
docker exec $CT bash -c 'curl -K /tmp/curl.cfg -s -m10 http://127.0.0.1:5601/api/status | grep -o wazuhCustomTabs | head -1' | sed 's/^/plugin loaded by the dashboard: /'
# ---- after ----
timeout 600 $NS node seed-recall.js recall "$A>$B" 2>&1 | grep -E '"ok":false|summary' | cut -c1-240
timeout 420 $NS node inventory.js "up-$B-after" $S/ft 2>&1 | cut -c1-300
node $S/idx5/compare-inventory.js $S/ft/up-$A-before/inventory.json $S/ft/up-$B-after/inventory.json | cut -c1-200
docker exec $CT bash -c 'cat /tmp/e2e-run/lists/ciscat-exclusions /tmp/e2e-run/lists/ciscat-targets 2>/dev/null | md5sum | cut -c1-12' | sed 's/^/data fingerprint after: /'
for m in states alerts; do CT=$CT timeout 700 $NS node $S/idx5/content.js "up-$A-to-$B" $m $S/ft 2>&1 | grep -E '"ok":false|summary|FATAL' | cut -c1-300; done
docker exec $CT bash -c 'curl -K /tmp/curl.cfg -s -X POST "https://127.0.0.1:9200/wazuh-states-sca/_open" >/dev/null'
echo "== done upgrade $A -> $B: $(date +%T)"
