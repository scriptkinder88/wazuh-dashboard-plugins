#!/bin/bash
# usage: CT=realsvc inpage-run.sh <version>   in-page custom plugin of one release: install the stock package, put the build in the store, run the dnf hook,
# then: hook mode and exit, custom code present in the page bundle, the in-page routes (exclusion register PDF, SCA report PDF), and the app smoke test.
V=$1; CT=${CT:-realsvc}; S=/opt/e2e-bench; OUTD=/home/builder/e2e/work/out/$V; LOG=$S/compat/inpage-$V.log
exec > >(tee $LOG) 2>&1
echo "== in-page $V ($CT): $(date +%T)"
[ -f $OUTD/wazuh-$V.zip ] || { echo "NO BUILD for $V"; exit 1; }
R=/home/builder/wzpkg/wazuh-dashboard-$V-1.x86_64.rpm; [ -s $R ] || { curl -fsSL --retry 3 -m 900 -o $R.part https://packages.wazuh.com/4.x/yum/wazuh-dashboard-$V-1.x86_64.rpm && mv $R.part $R; } || { echo "DOWNLOAD FAILED"; exit 1; }
docker cp $R $CT:/tmp/wd.rpm >/dev/null; rm -f $R
NS="nsenter -t $(docker inspect $CT --format '{{.State.Pid}}') -n"
docker exec $CT bash -c "
systemctl stop wazuh-dashboard; rm -rf /usr/share/wazuh-dashboard/plugins/wazuhCustomTabs
for i in \$(seq 1 10); do curl -K /tmp/curl.cfg -s -m20 -X DELETE 'https://127.0.0.1:9200/.kibana*' -o /dev/null; done
rpm -Uvh --oldpackage --nodeps --force /tmp/wd.rpm >/dev/null 2>&1; rm -f /tmp/wd.rpm; echo installed: \$(rpm -q wazuh-dashboard)
rm -rf /opt/ciscat/dashboard-plugins; mkdir -p /opt/ciscat/dashboard-plugins/$V"
docker cp $OUTD/wazuh-$V.zip $CT:/opt/ciscat/dashboard-plugins/$V/wazuh.zip; docker cp $OUTD/wazuh-$V.zip.sha256 $CT:/opt/ciscat/dashboard-plugins/$V/wazuh.zip.sha256; docker cp $OUTD/stock-$V.sha256 $CT:/opt/ciscat/dashboard-plugins/$V/stock.sha256
docker exec $CT bash -c 'chown -R root:root /opt/ciscat/dashboard-plugins; find /opt/ciscat/dashboard-plugins -type d -exec chmod 755 {} +; find /opt/ciscat/dashboard-plugins -type f -exec chmod 644 {} +'
docker exec $CT bash -c 'systemctl start wazuh-dashboard; for i in $(seq 1 60); do c=$(curl -K /tmp/curl.cfg -m5 -o /dev/null -w "%{http_code}" http://127.0.0.1:5601/api/status); [ "$c" = 200 ] && break; sleep 5; done; echo "stock dashboard http=$c"
test -x /usr/local/sbin/ciscat-dashboard-plugin-reapply.sh || bash /opt/wazuh-tools/install-offline.sh >/dev/null 2>&1
/usr/local/sbin/ciscat-dashboard-plugin-reapply.sh; echo "hook exit=$?"
grep -E "APPLIED|NOT APPLIED|writable|not safe|REFUS|rolled|fail" /var/log/ciscat-dashboard-plugin.log | tail -3 | cut -c1-230
bash /opt/wazuh-tools/install-advanced-tools.sh > /tmp/inst.out 2>&1; grep -E "^RESULT" /tmp/inst.out
bash /tmp/rs.sh >/dev/null 2>&1; systemctl restart wazuh-dashboard; sleep 20; for i in $(seq 1 60); do c=$(curl -K /tmp/curl.cfg -m5 -o /dev/null -w "%{http_code}" http://127.0.0.1:5601/api/status); [ "$c" = 200 ] && break; sleep 5; done; echo "customised dashboard http=$c"
echo "custom code in the wazuh plugin bundle: $(grep -l "fim-host-" /usr/share/wazuh-dashboard/plugins/wazuh/target/public/*.js 2>/dev/null | wc -l) file(s)"'
docker exec $CT bash -c 'grep -q "APPLIED custom plugin (exact) for '$V' " /var/log/ciscat-dashboard-plugin.log && echo "HOOK: applied exact build for '$V'" || echo "HOOK-NOT-APPLIED: the test below proves nothing"'
docker exec $CT bash -c 'n=$(grep -l "fim-host-" /usr/share/wazuh-dashboard/plugins/wazuh/target/public/*.js 2>/dev/null | wc -l); [ $n -gt 0 ] && echo "CUSTOM-CODE-PRESENT" || echo "CUSTOM-CODE-MISSING: the test below proves nothing"'
docker cp $S/idx5/inpage-test.sh $CT:/tmp/inpage-test.sh >/dev/null; docker exec $CT bash /tmp/inpage-test.sh $V 2>&1 | cut -c1-200
cd $S/idx5; timeout 600 $NS node smoke.js "inpage-$V" 2>&1 | grep -E '"ok":false|summary' | cut -c1-240
echo "== done in-page $V: $(date +%T)"
