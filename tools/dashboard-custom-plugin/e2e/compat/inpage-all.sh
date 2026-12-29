#!/bin/bash
CT=$1; shift; C=/opt/e2e-bench/compat
for v in "$@"; do CT=$CT bash $C/inpage-run.sh $v > /dev/null 2>&1; done; touch $C/INPAGE-DONE-$CT
