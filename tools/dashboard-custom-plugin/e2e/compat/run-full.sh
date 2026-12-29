#!/bin/bash
# usage: run-full.sh <version> : installs that wazuh-dashboard rpm + the app, resets the stand-in state, runs the full suite
CT=${CT:-realsvc}; V=$1; S=/opt/e2e-bench; R=/home/builder/wzpkg/wazuh-dashboard-$V-1.x86_64.rpm; LOG=$S/compat/full-$V.log
exec > >(tee $LOG) 2>&1
echo "== $V: $(date +%T)"
if [ ! -s "$R" ]; then
  curl -fL --retry 3 -m 900 -o "$R.part" https://packages.wazuh.com/4.x/yum/wazuh-dashboard-$V-1.x86_64.rpm && mv "$R.part" "$R" || { echo "DOWNLOAD FAILED"; echo '{"summary":{"tag":"'$V'","passed":0,"failed":-1,"note":"rpm not downloadable"}}'; exit 1; }
fi
docker cp "$R" $CT:/tmp/wd.rpm >/dev/null
docker exec $CT bash -c '
rm -f /tmp/install-bad
systemctl stop wazuh-dashboard
for i in $(seq 1 10); do curl -K /tmp/curl.cfg -s -m20 -X DELETE "https://127.0.0.1:9200/.kibana*" -o /dev/null; done
rm -rf /usr/share/wazuh-dashboard/plugins/wazuhCustomTabs
rpm -Uvh --oldpackage --nodeps --force /tmp/wd.rpm 2>&1 | tail -1; rm -f /tmp/wd.rpm
echo "installed: $(rpm -q wazuh-dashboard)  platform: $(grep -m1 "\"version\"" /usr/share/wazuh-dashboard/package.json | tr -d " ,")"
systemctl start wazuh-dashboard
for i in $(seq 1 60); do c=$(curl -K /tmp/curl.cfg -m5 -o /dev/null -w "%{http_code}" http://127.0.0.1:5601/api/status); [ "$c" = 200 ] && break; sleep 5; done
bash /opt/wazuh-tools/install-advanced-tools.sh > /tmp/inst.out 2>&1; grep -E "RESULT|MISSING|FAILED|NOT running" /tmp/inst.out; grep -q "^RESULT: OK" /tmp/inst.out || { echo "INSTALL-NOT-OK"; touch /tmp/install-bad; }; ls /usr/share/wazuh-dashboard/plugins/wazuhCustomTabs/target/public/*.js >/dev/null 2>&1 || { echo "APP-BUNDLE-MISSING"; touch /tmp/install-bad; }
rm -f /tmp/e2e-run/lists/ciscat-requests /tmp/e2e-run/lists/ciscat-schedule /tmp/e2e-run/lists/ciscat-targets; cp /tmp/ciscat-exclusions.sample /tmp/e2e-run/lists/ciscat-exclusions
bash /tmp/rs.sh >/dev/null 2>&1
systemctl restart wazuh-dashboard
sleep 20
for i in $(seq 1 60); do c=$(curl -K /tmp/curl.cfg -m5 -o /dev/null -w "%{http_code}" http://127.0.0.1:5601/api/status); [ "$c" = 200 ] && break; sleep 5; done; echo "dashboard http=$c after $((i*5))s"'
docker exec $CT bash -c 'test ! -f /tmp/install-bad' || { echo '{"summary":{"tag":"'$V'","passed":0,"failed":-1,"note":"installer not OK: version NOT tested"}}'; echo "== done $V (NOT TESTED)"; exit 2; }
docker exec $CT bash -c 'curl -K /tmp/curl.cfg -s -m10 http://127.0.0.1:5601/api/status | grep -o "wazuhCustomTabs" | head -1' | grep -q wazuhCustomTabs || { echo '{"summary":{"tag":"'$V'","passed":0,"failed":-1,"note":"app not loaded by the dashboard: version NOT tested"}}'; echo "== done $V (NOT TESTED)"; exit 2; }
echo "app bundle sha: $(docker exec $CT bash -c 'cat /usr/share/wazuh-dashboard/plugins/wazuhCustomTabs/target/public/*.js | sha256sum | cut -c1-16')"
rm -rf $S/ft/$V
cd $S/idx5 && nsenter -t $(docker inspect $CT --format '{{.State.Pid}}') -n node fulltest.js $V $S/ft 2>&1 | grep -E '"ok":false|summary' | cut -c1-260
# recall after a dashboard restart, per version: seed -> restart -> recall in a new browser -> inventory of every control
docker exec $CT bash -c 'rm -f /tmp/e2e-run/lists/ciscat-requests /tmp/e2e-run/lists/ciscat-schedule /tmp/e2e-run/lists/ciscat-targets; cp /tmp/ciscat-exclusions.sample /tmp/e2e-run/lists/ciscat-exclusions'; docker exec $CT bash /tmp/rs.sh >/dev/null 2>&1
NS="nsenter -t $(docker inspect $CT --format '{{.State.Pid}}') -n"
cd $S/idx5; timeout 600 $NS node seed-recall.js seed $V 2>&1 | grep -E '"ok":false|summary' | cut -c1-240
docker exec $CT bash -c 'systemctl restart wazuh-dashboard; sleep 20; for i in $(seq 1 60); do c=$(curl -K /tmp/curl.cfg -m5 -o /dev/null -w "%{http_code}" http://127.0.0.1:5601/api/status); [ "$c" = 200 ] && break; sleep 5; done'
timeout 600 $NS node seed-recall.js recall $V 2>&1 | grep -E '"ok":false|summary' | cut -c1-240
timeout 420 $NS node inventory.js $V $S/ft 2>&1 | cut -c1-400
# content checks in both data modes, then back to the normal state
for m in states alerts; do CT=$CT timeout 700 $NS node content.js $V $m $S/ft 2>&1 | grep -E '"ok":false|summary|FATAL' | cut -c1-300; done
docker exec $CT bash -c 'curl -K /tmp/curl.cfg -s -X POST "https://127.0.0.1:9200/wazuh-states-sca/_open" >/dev/null'
echo "== done $V: $(date +%T)"
