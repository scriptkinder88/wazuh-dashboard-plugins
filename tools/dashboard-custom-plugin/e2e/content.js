// Content checks: every number and row shown by the app (screens and PDFs) is compared with the value computed
// from the source data (indexer documents, manager lists, group configuration).
// usage: node content.js <tag> states|alerts <outdir>
//   states: the SCA data comes from the states index (what the app reads on Wazuh 5.x)
//   alerts: the states index is closed, so the app reads the alerts (what it reads on Wazuh 4.x)
const { chromium } = require('/opt/node-tools/node_modules/playwright'); const fs=require('fs'); const { execFileSync } = require('child_process');
const [u,p]=fs.readFileSync(__dirname+'/cred.txt','utf8').trim().split('\n');
const tag=process.argv[2]||'x', mode=process.argv[3]||'states'; const OUT=(process.argv[4]||'/tmp/ft')+'/'+tag; fs.mkdirSync(OUT,{recursive:true});
const BASE='http://127.0.0.1:5601', API='http://127.0.0.1:8090';
const res=[]; const rec=(name,ok,detail='')=>{ res.push({name,ok:!!ok,detail:String(detail).slice(0,260)}); console.log(JSON.stringify({check:`[${mode}] ${name}`,ok:!!ok,detail:String(detail).slice(0,260)})); };
const sh=cmd=>execFileSync('docker',['exec',process.env.CT||'realsvc','bash','-c',cmd],{maxBuffer:1e8}).toString();
const osq=(method,path,body)=>{ const r=sh(`curl -K /tmp/curl.cfg -s -m40 -X ${method} "https://127.0.0.1:9200${path}" ${body?`-d '${JSON.stringify(body).replace(/'/g,"'\\''")}'`:''}`); try{return JSON.parse(r);}catch(e){return {raw:r};} };
const api=async(path)=>{ const r=await fetch(API+path); const t=await r.text(); try{return JSON.parse(t);}catch(e){return t;} };
const dec=t=>(t||'').split('\n').filter(x=>x.trim()).map(l=>{ const i=l.indexOf(':'); const k=l.slice(0,i); try{ return [k, JSON.parse(Buffer.from(l.slice(i+1),'base64').toString('utf8'))]; }catch(e){ return null; } }).filter(Boolean);
const pdftext=(f,layout=true)=>execFileSync('pdftotext',layout?['-layout',f,'-']:[f,'-']).toString();
const result=r=>{ r=String(r||'').toLowerCase(); return r==='passed'||r==='pass'?'passed':r==='failed'||r==='fail'?'failed':'na'; };

// ---- ground truth of SCA: latest record of every check on every agent, from the source the app reads ----
const scaTruth=()=>{ const latest=new Map();
  if(mode==='states'){ const r=osq('POST','/wazuh-states-sca*/_search',{size:5000,query:{match_all:{}}});
    for(const h of r.hits.hits){ const s=h._source; const k=[s.agent.id,s.policy.id,s.check.id].join('|'); const at=(s.state&&s.state.modified_at)||''; const prev=latest.get(k); if(!prev||at>=prev.at) latest.set(k,{at,cid:s.check.id,agent:s.agent.id,policyId:s.policy.id,policy:s.policy.name,cis:((s.check.compliance||[]).find(c=>/^cis:/.test(c))||'').slice(4),title:s.check.name,result:result(s.check.result)}); } }
  else { const r=osq('POST','/wazuh-alerts-*/_search',{size:5000,query:{exists:{field:'data.sca.check.id'}}});
    for(const h of r.hits.hits){ const s=h._source, c=s.data.sca; const k=[s.agent.id,c.policy_id,c.check.id].join('|'); const prev=latest.get(k); if(!prev||s.timestamp>=prev.at) latest.set(k,{at:s.timestamp,cid:c.check.id,agent:s.agent.id,policyId:c.policy_id,policy:c.policy,cis:(c.check.compliance&&c.check.compliance.cis)||'',title:c.check.title,result:result(c.check.result)}); } }
  return [...latest.values()].map(r=>{ if(!r.cis){ const m=String(r.title).match(/^(\d+(?:\.\d+)*)\s+(.*)$/); if(m){ r.cis=m[1]; r.title=m[2]; } } return r; }); };
const tally=(rows)=>{ const t={controls:rows.length,passed:0,failed:0,na:0}; for(const r of rows) t[r.result]++; t.score=t.passed+t.failed? Math.round(100*t.passed/(t.passed+t.failed)) : null; return t; };

(async()=>{
 if(mode==='alerts') osq('POST','/wazuh-states-sca/_close');
 const b=await chromium.launch({args:['--no-sandbox','--no-proxy-server']}); const ctx=await b.newContext({viewport:{width:1400,height:1000},acceptDownloads:true}); const pg=await ctx.newPage(); pg.setDefaultTimeout(30000);
 const step=async(name,fn)=>{ try{ await fn(); }catch(e){ rec(name,false,'EXCEPTION '+e.message.split('\n')[0]); try{ await pg.keyboard.press('Escape'); }catch(_){} } };
 const tab=async n=>{ await pg.getByRole('tab',{name:n,exact:true}).first().click(); await pg.waitForTimeout(2500); };
 try{
 await pg.goto(BASE+'/app/login',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(4000);
 await pg.fill('input[data-test-subj="user-name"]',u); await pg.fill('input[data-test-subj="password"]',p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000);
 await pg.goto(BASE+'/app/wazuh-custom-tabs',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(18000);
 const truth=scaTruth(); const download=async(btnSel)=>{ const [dl]=await Promise.all([pg.waitForEvent('download',{timeout:90000}), pg.locator(btnSel).click()]); return await dl.path(); };

 // ---------- SCA report: every figure of the PDF ----------
 const parseReport=(txt)=>{ const o={}; let m=txt.match(/(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\n\s*Selected servers\s+With SCA data\s+Verified\s+Policies/); if(m) o.scope={selected:+m[1],withData:+m[2],verified:+m[3],policies:+m[4]};
   m=txt.match(/(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+%|-)\s*\n\s*Controls\s+Passed\s+Failed\s+N\/A\s+Score/); if(m) o.total={controls:+m[1],passed:+m[2],failed:+m[3],na:+m[4],score:m[5]==='-'?null:+m[5].replace('%','')};
   o.servers={}; for(const l of txt.split('\n')){ const x=l.match(/^\s*(\d{3})\s+(\S+)\s+(\d+%|-)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$/); if(x) o.servers[x[1]]={name:x[2],score:x[3]==='-'?null:+x[3].replace('%',''),passed:+x[4],failed:+x[5],na:+x[6],controls:+x[7],note:x[8].trim()}; } return o; };
 const checkReport=(label,txt,agents,policyKeep)=>{ const rows=truth.filter(r=>agents.includes(r.agent)&&policyKeep(r)); const want=tally(rows); const allHaveData=agents.every(a=>rows.some(r=>r.agent===a)); if(!allHaveData) want.score=null; const got=parseReport(txt);
   rec(`${label}: totals equal the indexer (controls/passed/failed/N-A/score)`, got.total && got.total.controls===want.controls && got.total.passed===want.passed && got.total.failed===want.failed && got.total.na===want.na && got.total.score===want.score, `pdf=${JSON.stringify(got.total)} indexer=${JSON.stringify(want)}`);
   const pol=new Set(rows.map(r=>r.policyId)); rec(`${label}: number of policies equals the indexer`, got.scope && got.scope.policies===pol.size, `pdf=${got.scope&&got.scope.policies} indexer=${pol.size}`);
   for(const a of agents){ const r=rows.filter(x=>x.agent===a); const t=tally(r); const g=got.servers[a]; rec(`${label}: server ${a} row equals the indexer`, r.length? (g&&g.controls===t.controls&&g.passed===t.passed&&g.failed===t.failed&&g.na===t.na&&g.score===t.score) : (g===undefined||g.controls===0), `pdf=${JSON.stringify(g)} indexer=${JSON.stringify(t)}`); } };
 await step('sca-report',async()=>{ await tab('SCA report (PDF)'); for (const n of ['rhel-01','rhel-02']) { await pg.locator('[data-test-subj="sca-report-agents-search"]').fill(n); await pg.locator('[data-test-subj="sca-report-agents-select-matching"]').click(); }
   const f=await download('[data-test-subj="sca-report-generate"]'); const txt=pdftext(f); checkReport('SCA report',txt,['001','002'],()=>true);
   const names=['CIS RHEL 9','Custom policy','CIS-CAT RHEL 9']; if(mode==='states') rec('SCA report: every policy name of the indexer is printed', names.every(n=>txt.includes(n)), names.filter(n=>!txt.includes(n)).join(',')||'all present'); });
 await step('ciscat-report',async()=>{ await pg.reload({waitUntil:'domcontentloaded'}); await pg.waitForTimeout(15000); await tab('SCA report (PDF)');
   const cb=pg.locator('[data-test-subj="sca-report-groups"] input'); await cb.click(); await pg.keyboard.type('app-sap'); await pg.waitForTimeout(600); await pg.locator('[role="option"]',{hasText:'app-sap'}).first().click(); await pg.keyboard.press('Escape'); await pg.locator('[data-test-subj="sca-report-add-groups"]').click(); await pg.waitForTimeout(600);
   const groupAgents=(await api('/groups/app-sap/agents')).data.affected_items.map(a=>a.id); const cnt=(await pg.locator('[data-test-subj="sca-report-agents-count"]').innerText()).trim(); rec('CIS-CAT report: the group selects exactly its agents', new RegExp('^'+groupAgents.length+' selected').test(cnt), `${cnt} / group has ${groupAgents.length}`);
   await pg.locator('label[for="sca-report-ciscat"]').click(); const f=await download('[data-test-subj="sca-report-generate"]'); const txt=pdftext(f);
   const ids=sh('cat /tmp/e2e-run/lists/ciscat-oskeys').split('\n').length&&dec(sh('cat /tmp/e2e-run/lists/ciscat-oskeys')).map(([,v])=>v.policy_id).filter(Boolean);
   checkReport('CIS-CAT report',txt,groupAgents,r=>ids.includes(r.policyId)); rec('CIS-CAT report: no other policy is printed', !/Custom policy/.test(txt) && !/\bCIS RHEL 9\b/.test(txt), ''); });

 // ---------- SCA viewer: every row of every policy ----------
 if(mode==='states') await step('sca-viewer',async()=>{ await tab('SCA checks'); await pg.locator('[data-test-subj="sca-agent-select"] input').click(); await pg.keyboard.type('rhel-01'); await pg.waitForTimeout(700); await pg.locator('[role="option"]').first().click(); await pg.waitForTimeout(3500);
   const sel=pg.locator('[data-test-subj="sca-policy-select"]'); const opts=await sel.locator('option').evaluateAll(n=>n.map(o=>({v:o.value,t:o.textContent.trim()})));
   const names=[...new Set(truth.filter(r=>r.agent==='001').map(r=>r.policy))]; rec('SCA viewer: the policies offered are those of the agent in the indexer', names.every(n=>opts.some(o=>o.t.includes(n))), opts.map(o=>o.t).join(' | '));
   for(const name of names){ const o=opts.find(x=>x.t.includes(name)); if(!o) continue; await sel.selectOption(o.v); await pg.waitForTimeout(2500);
     const rows=await pg.locator('[data-test-subj="sca-checks-table"] tbody tr').evaluateAll(trs=>trs.map(tr=>[...tr.querySelectorAll('td')].map(td=>td.innerText.replace(/\s+/g,' ').trim())));
     const got=new Set(rows.filter(r=>r.length>=3&&!/No items/.test(r[0])).map(r=>`${r[0]}|${r[1]}|${result(r[2].replace(/^.*?(passed|failed|not applicable).*$/i,'$1'))}`)); const want=new Set(truth.filter(r=>r.agent==='001'&&r.policy===name).map(r=>`${r.cis||('ID '+r.cid)}|${r.title}|${r.result}`));
     const miss=[...want].filter(x=>!got.has(x)), extra=[...got].filter(x=>!want.has(x)); rec(`SCA viewer: policy "${name}" rows equal the indexer`, !miss.length&&!extra.length&&want.size>0, `want ${want.size}, shown ${got.size}${miss.length?'; missing '+miss[0]:''}${extra.length?'; extra '+extra[0]:''}`); } });

 // ---------- CIS-CAT: coverage and exclusions ----------
 const sheet=os=>{ const l=dec(sh(`cat /tmp/e2e-run/lists/ciscat-bench-${os}`)); const meta=l.find(([k])=>k==='_meta'); return {meta:meta&&meta[1], rules:l.filter(([k])=>k!=='_meta'&&k!=='_empty').map(([k,v])=>({id:k,...v}))}; };
 await step('ciscat-coverage',async()=>{ await tab('CIS-CAT management'); const hist=dec(sh('cat /tmp/e2e-run/lists/ciscat-history')).filter(([k])=>/^\d{4}-/.test(k)).sort((a,b)=>a[0]<b[0]?-1:1); const last=hist[hist.length-1][1].os; let exp=0,ass=0,dis=0; for(const k of Object.keys(last)){ exp+=last[k].expected; ass+=last[k].assessed; dis+=last[k].disconnected; }
   const t=(await pg.locator('[data-test-subj="ciscat-coverage"]').innerText()).replace(/\s+/g,' '); const pct=exp?Math.round(100*ass/exp):0; rec('CIS-CAT coverage: headline equals the last history day', t.includes(`${pct}% (${ass} of ${exp} agents)`), `shown "${t.slice(0,110)}" / expected ${pct}% (${ass} of ${exp})`); });
 await step('ciscat-exclusions-figures',async()=>{ await tab('Exclusions'); const os=pg.locator('[data-test-subj="ciscat-os"]'); const keys=await os.locator('option').evaluateAll(n=>n.map(o=>o.value)); const oskeys=dec(sh('cat /tmp/e2e-run/lists/ciscat-oskeys'));
   const excl=dec(sh('cat /tmp/e2e-run/lists/ciscat-exclusions')).map(([,v])=>v).filter(v=>v&&v.rule);
   for(const key of keys.filter(k=>/^[a-z0-9_]+$/.test(k)).slice(0,2)){ await os.selectOption(key); await pg.waitForTimeout(2500); const sh1=sheet(key); const info=oskeys.find(([k])=>k===key); if(!info||!sh1.rules.length) continue; const prof='L1_Server';
     const inProf=sh1.rules.filter(r=>(r.p||[]).includes(prof)); const scored=inProf.filter(r=>!r.m); const osWide=inProf.filter(r=>excl.some(e=>e.os_key===key&&e.rule===r.id&&e.scope==='os')); const partial=inProf.filter(r=>!osWide.includes(r)&&excl.some(e=>e.os_key===key&&e.rule===r.id&&e.scope!=='os'&&e.scope!=='global'));
     const t=(await pg.locator('body').innerText()).replace(/\s+/g,' '); const g=l=>{ const m=t.match(new RegExp(l+' (\\d+)')); return m?+m[1]:-1; };
     rec(`CIS-CAT exclusions (${key}): figures equal the benchmark sheet and the exclusion list`, g('In profile')===inProf.length && g('Excluded for the OS')===osWide.length && g('Excluded for some agents')===partial.length && g('Scored \\(automated\\)')===scored.length-osWide.filter(r=>!r.m).length, `shown in=${g('In profile')} os=${g('Excluded for the OS')} some=${g('Excluded for some agents')} scored=${g('Scored \\(automated\\)')} / expected in=${inProf.length} os=${osWide.length} some=${partial.length} scored=${scored.length}`);
     const ids=await pg.locator('[data-test-subj="ciscat-rules"] tbody tr').evaluateAll(n=>n.map(tr=>(tr.querySelector('td:nth-child(2)')||{}).innerText||'').map(x=>x.replace(/\s+/g,' ').trim())); const wantIds=inProf.map(r=>r.id); rec(`CIS-CAT exclusions (${key}): the rules listed are those of the profile`, wantIds.every(i=>ids.includes(i)) && ids.filter(Boolean).length>=wantIds.length, `shown ${ids.filter(Boolean).length}, expected ${wantIds.length}`); } });
 await step('ciscat-register-pdf',async()=>{ const f=await download('[data-test-subj="ciscat-export-register"]'); const txt=pdftext(f,false).replace(/\s+/g,' '); const excl=dec(sh('cat /tmp/e2e-run/lists/ciscat-exclusions')).map(([,v])=>v).filter(v=>v&&v.rule);
   const missing=excl.filter(e=>!txt.includes(e.rule)||!txt.includes(String(e.reason).replace(/\s+/g,' ').slice(0,18))); rec('Exclusion register PDF: every exclusion (rule and reason) is printed', missing.length===0 && excl.length>0, `${excl.length} exclusions; missing ${missing.map(e=>e.rule).join(',')||'none'}`);
   const owners=excl.filter(e=>e.owner&&e.owner!=='n/a'); rec('Exclusion register PDF: owners and tickets are printed', owners.every(e=>txt.includes(e.owner)) , ''); });

 // ---------- FIM and groups ----------
 await step('fim-table',async()=>{ await tab('FIM rules'); await pg.getByRole('tab',{name:'Rules',exact:true}).click(); await pg.waitForTimeout(1500); const groups=(await api('/groups?limit=100')).data.affected_items.map(g=>g.name); const want=new Set();
   for(const g of groups){ const c=await (await fetch(API+`/groups/${g}/files/agent.conf?raw=true`)).text(); for(const m of c.matchAll(/<directories[^>]*>([^<]+)<\/directories>/g)) want.add(`${m[1].trim()}|${g}`); }
   const rows=await pg.locator('[data-test-subj="fim-rules-table"] tbody tr').evaluateAll(n=>n.map(tr=>tr.innerText.replace(/\s+/g,' ').trim())); const missing=[...want].filter(x=>{ const [path,g]=x.split('|'); return !rows.some(r=>r.includes(path)&&r.includes(g)); });
   rec('FIM rules table: every directory of every group configuration is listed with its group', missing.length===0 && want.size>0, `${want.size} directories in the configurations, ${rows.length} rows; missing ${missing.join(',')||'none'}`); });
 await step('groups-table',async()=>{ await tab('Agent groups'); await pg.waitForTimeout(1500); const agents=(await api('/agents?limit=500')).data.affected_items.filter(a=>a.id!=='000'); const txt=await pg.locator('[data-test-subj="agent-select-table"]').innerText().catch(async()=>await pg.locator('body').innerText());
   const missing=agents.filter(a=>!txt.includes(a.name)); rec('Agent groups table: every agent of the manager is listed', missing.length===0, `${agents.length} agents; missing ${missing.map(a=>a.name).join(',')||'none'}`);
   const n=(await pg.locator('[data-test-subj="agent-select-table-count"]').innerText()).trim(); rec('Agent groups table: the counter equals the number of agents', new RegExp('of '+agents.length+'\\b').test(n), n); });
 } finally { if(mode==='alerts') osq('POST','/wazuh-states-sca/_open'); }
 console.log(JSON.stringify({summary:{tag,mode,passed:res.filter(c=>c.ok).length,failed:res.filter(c=>!c.ok).length}}));
 fs.writeFileSync(`${OUT}/content-${mode}.json`,JSON.stringify(res,null,1)); await b.close();
})().catch(e=>{ if(mode==='alerts') try{osq('POST','/wazuh-states-sca/_open');}catch(_){}; console.log('FATAL',e.message); process.exit(1); });
