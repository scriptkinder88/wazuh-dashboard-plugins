#!/bin/bash
# usage: chains-run.sh <CT> <listfile>   each line = versions of one chain; a chain is rerun (max 3 tries) until its log says done
CT=$1; L=$2; C=/opt/e2e-bench/compat
while read -r line; do [ -z "$line" ] && continue; set -- $line; first=$1; last=${@: -1}; log=$C/chain-$first-to-$last-n$#.log
  for try in 1 2 3; do grep -q "^== done chain" $log 2>/dev/null && break
    docker ps >/dev/null 2>&1 || { sleep 120; }
    CT=$CT bash $C/chain.sh $line > /dev/null 2>&1
  done
done < $L
touch $C/CHAINS-DONE-$CT
