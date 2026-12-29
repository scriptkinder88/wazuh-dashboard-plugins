#!/bin/bash
CT=${CT:-realsvc}; SUF=${CT#realsvc}; export CT
S=/opt/e2e-bench
for v in "$@"; do
  # the docker daemon dies now and then: bring it back before each version
  docker ps >/dev/null 2>&1 || { (setsid nohup dockerd --iptables=false --bridge=none >/tmp/dockerd.log 2>&1 &); sleep 15; docker start $CT >/dev/null; sleep 40; docker start osbk$SUF imp$SUF >/dev/null; docker exec $CT systemctl start wazuh-dashboard; sleep 60; }
  bash $S/compat/run-full.sh $v > /dev/null 2>&1
  [ "$v" != 4.13.1 ] && [ "$v" != 4.14.12 ] && [ "$v" != 4.14.10 ] && rm -f /home/builder/wzpkg/wazuh-dashboard-$v-1.x86_64.rpm
done
echo ALL-DONE > $S/compat/FULL-DONE$SUF
