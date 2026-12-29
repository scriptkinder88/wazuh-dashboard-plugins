// usage: node compare-inventory.js <before.json> <after.json> : lists controls that disappeared, appeared or changed state
const fs=require('fs'); const A=JSON.parse(fs.readFileSync(process.argv[2])).inv, B=JSON.parse(fs.readFileSync(process.argv[3])).inv;
const key=c=>[c.t,c.s,c.a,c.x].join('|'); let lost=0, gained=0;
for(const v of new Set([...Object.keys(A),...Object.keys(B)])){ const a=new Set((A[v]||[]).map(key)), b=new Set((B[v]||[]).map(key));
  for(const k of a) if(!b.has(k)){ lost++; console.log('LOST    ',v,'::',k); } for(const k of b) if(!a.has(k)){ gained++; console.log('NEW     ',v,'::',k); } }
console.log(JSON.stringify({lost,gained})); process.exit(lost?1:0);
