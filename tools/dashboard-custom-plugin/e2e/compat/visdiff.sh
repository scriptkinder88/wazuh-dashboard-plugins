#!/bin/bash
# usage: visdiff.sh <version> : compares every screenshot of <version> with the 4.14.12 baseline (content area, top 60px = platform header excluded)
S=/opt/e2e-bench/ft; V=$1; B=$S/4.14.12; OUT=$S/$V/_diff; mkdir -p $OUT
n=0; flagged=0; missing=0
for f in $B/*.png; do
  b=$(basename $f); g=$S/$V/$b; n=$((n+1))
  [ -f "$g" ] || { echo "MISSING $b"; missing=$((missing+1)); continue; }
  w=$(identify -format %w $f); h=$(identify -format %h $f); w2=$(identify -format %w $g); h2=$(identify -format %h $g)
  [ "$w x $h" = "$w2 x $h2" ] || { echo "SIZE $b $w x $h vs $w2 x $h2"; flagged=$((flagged+1)); continue; }
  ae=$(compare -metric AE -fuzz 6% -crop ${w}x$((h-60))+0+60 +repage $f $g $OUT/${b%.png}-diff.png 2>&1 | awk '{print $1}')
  pct=$(python3 -c "print(round(100*$ae/($w*($h-60)),2))")
  if python3 -c "import sys; sys.exit(0 if $pct>1.5 else 1)"; then echo "DIFF $b $pct%"; flagged=$((flagged+1)); else rm -f $OUT/${b%.png}-diff.png; fi
done
echo "visdiff $V: $n compared, $flagged flagged, $missing missing"
