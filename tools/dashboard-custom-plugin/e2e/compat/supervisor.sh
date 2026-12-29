#!/bin/bash
# Keeps the whole test bench alive: docker daemon, the two stacks (container + OpenSearch + imposter + stand-in + dashboard) and the two
# version streams. Every 60 s: if something is down it is brought back; a dead stream restarts on the versions it has not finished.
S=/opt/e2e-bench/compat; LOG=$S/supervisor.log
say(){ echo "$(date +%T) $*" >> $LOG; }
up_stack(){ CT=$1; SUF=${CT#realsvc}
  docker ps --format '{{.Names}}' | grep -qx $CT || { say "starting $CT"; docker start $CT >/dev/null 2>&1; sleep 25; }
  # OpenSearch and imposter share the network of the stack container: they must start after it
  for n in osbk$SUF imp$SUF; do docker ps --format '{{.Names}}' | grep -qx $n || { say "starting $n"; docker start $n >/dev/null 2>&1; sleep 3; }; done
  docker exec $CT bash -c 'curl -K /tmp/curl.cfg -s -m5 -o /dev/null -w "%{http_code}" https://127.0.0.1:9200/_cluster/health' 2>/dev/null | grep -q 200 || return 0
  docker exec $CT bash -c 'ps -eo args | grep -q "[m]anager.py"' 2>/dev/null || { say "starting stand-in in $CT"; docker exec $CT bash /tmp/rs.sh >/dev/null 2>&1; }
  docker exec $CT bash -c 'systemctl is-active --quiet wazuh-dashboard' 2>/dev/null || { say "starting dashboard in $CT"; docker exec $CT systemctl start wazuh-dashboard; }
}
while true; do
  # disk guard: below 2.5 GB free, drop what can be regenerated (dashboard optimizer caches, journals, finished rpms)
  free=$(df --output=avail -BG / | tail -1 | tr -dc 0-9); if [ "${free:-9}" -lt 3 ]; then say "disk low (${free}G): cleaning"; for CT in realsvc realsvc2; do docker exec $CT bash -c 'journalctl --vacuum-size=20M >/dev/null 2>&1; rm -rf /var/log/journal/*/*.journal~ /tmp/*.rpm' 2>/dev/null; done; docker image prune -f >/dev/null 2>&1; fi
  if ! docker info >/dev/null 2>&1; then
    say "docker daemon DOWN"; pgrep -x dockerd >/dev/null || (setsid nohup dockerd --iptables=false --bridge=none >/tmp/dockerd.log 2>&1 &); sleep 20
  fi
  if docker info >/dev/null 2>&1; then
    for CT in realsvc realsvc2; do up_stack $CT; done
    for CT in realsvc realsvc2; do SUF=${CT#realsvc}
      [ -f $S/FULL-DONE$SUF ] && continue
      # a stream is alive when a run-all process carries its environment
      alive=0; for p in $(pgrep -f run-all-full.sh); do tr '\0' '\n' < /proc/$p/environ 2>/dev/null | grep -qx "CT=$CT" && alive=1; done
      if [ $alive = 0 ]; then
        todo=(); for v in $(cat $S/stream-$CT.list); do f=$S/full-$v.log; { grep -q "DOWNLOAD FAILED\|NOT TESTED" $f 2>/dev/null || { grep -q "^== done $v" $f 2>/dev/null && grep -q '"mode":"alerts"' $f; }; } || todo+=($v); done
        if [ ${#todo[@]} -gt 0 ]; then say "restarting stream $CT on: ${todo[*]}"; CT=$CT nohup bash $S/run-all-full.sh "${todo[@]}" >/dev/null 2>&1 & sleep 2
        else echo ALL-DONE > $S/FULL-DONE$SUF; say "stream $CT finished"; fi
      fi
    done
  fi
  sleep 60
done
