#!/bin/bash
# usage: CT=realsvc chain.sh <v1> <v2> <v3> ...   (versions in the order they are installed)
# v1: clean install + the app + data saved through the UI. Every next version: rpm -U over the previous one (the app folder is not part of the
# package and stays), dashboard started by hand, then: right package installed, app folder and bundle present, plugin loaded, data recalled,
# overwrite works, inventory of controls compared with the previous step, one screenshot per view compared with the previous step.
# Content checks (states and alerts data) at the last hop and whenever the platform version changes.
CT=${CT:-realsvc}; S=/opt/e2e-bench; ID=$(echo "$@" | tr ' ' '_' | cut -c1-60); LOG=$S/compat/chain-$1-to-${@: -1}-n$#.log
exec > >(tee $LOG) 2>&1
echo "== chain $* ($CT): $(date +%T)"
NS="nsenter -t $(docker inspect $CT --format '{{.State.Pid}}') -n"
rpmget(){ local v=$1 r=/home/builder/wzpkg/wazuh-dashboard-$1-1.x86_64.rpm; [ -s "$r" ] || { curl -fsSL --retry 3 -m 900 -o "$r.part" https://packages.wazuh.com/4.x/yum/wazuh-dashboard-$v-1.x86_64.rpm && mv "$r.part" "$r"; }; echo $r; }
wait_dash(){ docker exec $CT bash -c 'for i in $(seq 1 60); do c=$(curl -K /tmp/curl.cfg -m5 -o /dev/null -w "%{http_code}" http://127.0.0.1:5601/api/status); [ "$c" = 200 ] && break; sleep 5; done; echo "dashboard http=$c"'; }
inst(){ docker cp "$1" $CT:/tmp/wd.rpm >/dev/null; rm -f "$1"; docker exec $CT bash -c 'for i in $(seq 1 10); do curl -K /tmp/curl.cfg -s -m20 -X DELETE "https://127.0.0.1:9200/.kibana*" -o /dev/null; done; rpm -Uvh --oldpackage --nodeps --force /tmp/wd.rpm 2>&1 | tail -1 >/dev/null; rm -f /tmp/wd.rpm; echo "installed: $(rpm -q wazuh-dashboard) platform $(grep -m1 "\"version\"" /usr/share/wazuh-dashboard/package.json | tr -d " ,")"'; }
plat(){ docker exec $CT bash -c 'grep -m1 "\"version\"" /usr/share/wazuh-dashboard/package.json | tr -d " ,\""'; }
cd $S/idx5
FIRST=$1; shift
R=$(rpmget $FIRST) || { echo "DOWNLOAD FAILED $FIRST"; exit 1; }
docker exec $CT bash -c 'systemctl stop wazuh-dashboard; rm -rf /usr/share/wazuh-dashboard/plugins/wazuhCustomTabs'
inst $R; docker exec $CT rpm -q wazuh-dashboard | grep -q "wazuh-dashboard-$FIRST-" || { echo "START INVALID: the installed package is not $FIRST"; exit 1; }
docker exec $CT systemctl start wazuh-dashboard; wait_dash
docker exec $CT bash -c 'bash /opt/wazuh-tools/install-advanced-tools.sh > /tmp/inst.out 2>&1; grep -E "^RESULT" /tmp/inst.out; rm -f /tmp/e2e-run/lists/ciscat-requests /tmp/e2e-run/lists/ciscat-schedule /tmp/e2e-run/lists/ciscat-targets; cp /tmp/ciscat-exclusions.sample /tmp/e2e-run/lists/ciscat-exclusions; bash /tmp/rs.sh >/dev/null 2>&1; systemctl restart wazuh-dashboard'; sleep 15; wait_dash
timeout 600 $NS node seed-recall.js seed "$FIRST" 2>&1 | grep -E '"ok":false|summary' | cut -c1-200
docker exec $CT bash -c 'systemctl restart wazuh-dashboard'; sleep 15; wait_dash
PREV=$FIRST; PREVTAG="ch-$ID-$FIRST"; timeout 420 $NS node inventory.js "$PREVTAG" $S/ft 2>&1 | cut -c1-200; PREVPLAT=$(plat)
N=$#; I=0
for V in "$@"; do I=$((I+1))
  R=$(rpmget $V) || { echo "DOWNLOAD FAILED $V"; exit 1; }
  echo "-- hop $PREV -> $V"
  docker exec $CT systemctl stop wazuh-dashboard; inst $R
  docker exec $CT rpm -q wazuh-dashboard | grep -q "wazuh-dashboard-$V-" || { echo "HOP INVALID: the installed package is not $V"; exit 1; }
  docker exec $CT bash -c 'test -d /usr/share/wazuh-dashboard/plugins/wazuhCustomTabs && ls /usr/share/wazuh-dashboard/plugins/wazuhCustomTabs/target/public/*.js >/dev/null 2>&1 && echo "app folder and bundle after the upgrade: present" || echo "app folder or bundle after the upgrade: MISSING"'
  docker exec $CT systemctl start wazuh-dashboard; wait_dash
  docker exec $CT bash -c 'curl -K /tmp/curl.cfg -s -m10 http://127.0.0.1:5601/api/status | grep -o wazuhCustomTabs | head -1' | sed 's/^/plugin loaded by the dashboard: /'
  timeout 600 $NS node seed-recall.js recall "$PREV>$V" 2>&1 | grep -E '"ok":false|summary' | cut -c1-200
  TAG="ch-$ID-$V"; timeout 420 $NS node inventory.js "$TAG" $S/ft 2>&1 | cut -c1-200
  node compare-inventory.js $S/ft/$PREVTAG/inventory.json $S/ft/$TAG/inventory.json | cut -c1-200
  for f in $S/ft/$PREVTAG/view-*.png; do b=$(basename $f); w=$(identify -format %w $f); h=$(identify -format %h $f); ae=$(compare -metric AE -fuzz 6% -crop ${w}x$((h-60))+0+60 +repage $f $S/ft/$TAG/$b null: 2>&1 | awk '{print $1}'); pct=$(python3 -c "print(round(100*${ae:-0}/($w*($h-60)),2))"); python3 -c "import sys; sys.exit(0 if $pct>1.5 else 1)" && echo "VIEW DIFF $b $pct%"; done
  P=$(plat); if [ "$P" != "$PREVPLAT" ] || [ $I -eq $N ]; then for m in states alerts; do CT=$CT timeout 700 $NS node content.js "$TAG" $m $S/ft 2>&1 | grep -E '"ok":false|summary|FATAL' | cut -c1-260; done; docker exec $CT bash -c 'curl -K /tmp/curl.cfg -s -X POST "https://127.0.0.1:9200/wazuh-states-sca/_open" >/dev/null'; fi
  PREV=$V; PREVTAG=$TAG; PREVPLAT=$P
done
echo "== done chain $FIRST -> $V: $(date +%T)"
