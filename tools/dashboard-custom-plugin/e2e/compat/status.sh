#!/bin/bash
# one-screen status of the version matrix: per stream the current version, last log activity, stalls, containers, disk
S=/opt/e2e-bench; C=$S/compat; now=$(date +%s)
echo "== $(date +%T)  disk free: $(df -h / | awk 'NR==2{print $4}')  containers: $(docker ps --format '{{.Names}}' 2>/dev/null | tr '\n' ' ')"
for f in $(ls -t $C/full-*.log 2>/dev/null | head -60); do v=${f##*/full-}; v=${v%.log}; s=$(grep -E '^\{"summary":\{"tag"' $f | head -1 | sed 's/.*"passed":\([0-9-]*\),"failed":\([0-9-]*\).*/\1 ok \2 failed/'); done
printf "%-9s %-22s %-22s %-22s %s\n" version suite content-states/alerts recall+inventory age
for f in $(ls $C/full-*.log | sort -V); do v=${f##*/full-}; v=${v%.log}
  su=$(grep -E '"tag":"'$v'","passed"' $f | grep -v mode | head -1 | sed 's/.*"passed":\([0-9-]*\),"failed":\([0-9-]*\).*/\1\/\2/')
  ct=$(grep -E '"mode":"(states|alerts)"' $f | grep content -c); rc=$(grep -E '"mode":"recall"' $f | sed 's/.*"passed":\([0-9]*\),"failed":\([0-9]*\).*/\1\/\2/')
  inv=$(grep -o '"clickProblems":[0-9]*' $f | head -1)
  age=$(( (now - $(stat -c %Y $f)) / 60 ))
  printf "%-9s %-22s %-22s %-22s %sm\n" "$v" "${su:--}" "$(for m in states alerts; do grep -E '"tag":"'$v'","mode":"'$m'"' $f | sed 's/.*"mode":"\([a-z]*\)","passed":\([0-9]*\),"failed":\([0-9]*\).*/\1 \2\/\3/' | tr '\n' ' '; done)" "${rc:--} ${inv}" "$age"
done
echo "-- stalls (log untouched > 25 min while a runner is alive):"; for f in $(ls $C/full-*.log); do age=$(( (now - $(stat -c %Y $f)) / 60 )); pgrep -f "run-full.sh $(basename $f .log | sed s/full-//) " >/dev/null && [ $age -gt 25 ] && echo "  STALLED $f ${age}m"; done; true
