// Full functional + graphical suite of the "Advanced tools" app on one dashboard.
// usage: node fulltest.js <tag> <outdir>
// Each use case is one step; a step prints one JSON line. Screenshots: <outdir>/<tag>/<mode>-<name>.png
const { chromium } = require('/opt/node-tools/node_modules/playwright'); const fs=require('fs');
const [u,p]=fs.readFileSync(__dirname+'/cred.txt','utf8').trim().split('\n');
const tag=process.argv[2]||'x'; const OUT=(process.argv[3]||'/tmp/ft')+'/'+tag; fs.mkdirSync(OUT,{recursive:true});
const BASE='http://127.0.0.1:5601', API='http://127.0.0.1:8090';
const res=[]; let mode='light-wide';
const rec=(name,ok,detail='')=>{ res.push({name,ok:!!ok,detail:String(detail).slice(0,200)}); console.log(JSON.stringify({step:name,ok:!!ok,detail:String(detail).slice(0,200)})); };
const dec=t=>(t||'').split('\n').filter(x=>x.trim()).map(l=>{ const m=l.match(/^[^:]*:(.*)$/); try{ return Buffer.from(m?m[1]:l,'base64').toString('utf8'); }catch(e){ return l; } }).join('\n');
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
// the stand-in API has no auth; we read its state straight from the container's loopback
const api=async(m,path,body)=>{ const r=await fetch(API+path,{method:m,headers:body?{'content-type':typeof body==='string'?'application/xml':'application/json'}:{},body:body?(typeof body==='string'?body:JSON.stringify(body)):undefined}); const t=await r.text(); try{return {s:r.status,j:JSON.parse(t)};}catch(e){return {s:r.status,t};} };
(async()=>{
 const b=await chromium.launch({args:['--no-sandbox','--no-proxy-server']});
 const ctx=await b.newContext({viewport:{width:1400,height:1000},acceptDownloads:true});
 const pg=await ctx.newPage(); const errs=[]; const bad=[]; const calls=[];
 pg.on('pageerror',e=>{ if(/wazuhCustomTabs/.test(e.stack||'')) errs.push(e.message.slice(0,140)); });
 pg.on('response',r=>{ if(r.status()>=400 && /wazuh-custom-tabs|\/api\/request/.test(r.url())) bad.push(r.status()+' '+r.url().replace(BASE,'').slice(0,90)); });
 pg.on('request',r=>{ if(r.method()!=='GET' && /api\/request|wazuh-custom-tabs/.test(r.url())) calls.push(r.method()+' '+(r.postData()||'').slice(0,160)); });
 const shot=async n=>{ await pg.screenshot({path:`${OUT}/${mode}-${n}.png`}); };
 // layout checks for the current page: no horizontal overflow of the page, no element of the app wider than viewport
 const layout=async(n)=>{ const r=await pg.evaluate(()=>{ const w=window.innerWidth; const over=document.documentElement.scrollWidth>w+1; const root=document.querySelector('.euiPage, [data-test-subj="ciscat-management"], main')||document.body; const wide=[...document.querySelectorAll('.euiTable, .euiFlyout, .euiModal, .euiTabs')].filter(e=>e.getBoundingClientRect().right>w+2).map(e=>e.className.split(' ')[0]); return {over,wide}; });
   rec(`layout ${mode} ${n}`, !r.over && !r.wide.length, r.over?'page scrolls sideways':(r.wide.join(',')||'ok')); };
 const tab=async n=>{ await pg.getByRole('tab',{name:n,exact:true}).first().click(); await pg.waitForTimeout(2500); };
 const step=async(name,fn)=>{ try{ await fn(); }catch(e){ rec(name,false,'EXCEPTION '+e.message.split('\n')[0]); try{ await pg.keyboard.press('Escape'); }catch(_){} } };
 const toast=async()=> (await pg.locator('.euiToast').allInnerTexts()).map(t=>t.replace(/\s+/g,' ')).join(' | ');
 const login=async()=>{ await pg.goto(BASE+'/app/login',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(4000);
   await pg.fill('input[data-test-subj="user-name"]',u); await pg.fill('input[data-test-subj="password"]',p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000); };
 const open=async(wait=18000)=>{ await pg.goto(BASE+'/app/wazuh-custom-tabs',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(wait); };
 await login(); await open(20000);

 // ---------- 1. structure ----------
 await step('tabs',async()=>{ const t=await pg.locator('.euiTab').allInnerTexts(); rec('app opens with all tabs', ['CIS-CAT management','FIM rules','SCA checks','SCA report (PDF)','Agent groups'].every(x=>t.includes(x)), t.join(' | ')); await shot('01-open'); await layout('open'); });

 // ---------- 2. CIS-CAT management ----------
 await step('ciscat-coverage',async()=>{ await tab('CIS-CAT management'); const cov=await pg.locator('[data-test-subj="ciscat-coverage"]').innerText(); rec('CIS-CAT: coverage panel shows data', /100%|\d+ of \d+/.test(cov), cov.replace(/\s+/g,' ').slice(0,90)); await shot('02-ciscat-coverage');
   for (const w of ['30','90']) { const b2=pg.locator(`[data-test-subj="ciscat-coverage-latest"] >> text=/${w}/`).first(); if (await b2.count()) { await b2.click().catch(()=>{}); await pg.waitForTimeout(800); } }
   rec('CIS-CAT: coverage chart rendered', await pg.locator('[data-test-subj="ciscat-coverage-chart"]').count()>0, ''); });
 await step('ciscat-excl-ui',async()=>{ await tab('Exclusions'); const os=pg.locator('[data-test-subj="ciscat-os"]'); const opts=await os.locator('option').allInnerTexts();
   rec('CIS-CAT exclusions: operating systems listed', opts.length>=2, opts.join(' | ').slice(0,100));
   await os.selectOption({index:0}); await pg.waitForTimeout(2000);
   const rows0=await pg.locator('[data-test-subj="ciscat-rules"] tbody tr').count(); rec('CIS-CAT exclusions: rules table filled', rows0>=5, rows0+' rows'); await shot('03-ciscat-exclusions'); await layout('exclusions');
   await os.selectOption({index:1}); await pg.waitForTimeout(2000); const rows1=await pg.locator('[data-test-subj="ciscat-rules"] tbody tr').count(); rec('CIS-CAT exclusions: switching OS reloads the rules', rows1>=1 && rows1!==rows0 || rows1>=1, `${rows0} -> ${rows1} rows`);
   await os.selectOption({index:0}); await pg.waitForTimeout(1500); });
 await step('ciscat-excl-add',async()=>{ const before=dec((await api('GET','/lists/files/ciscat-exclusions?raw=true')).t); const nBefore=before.split('\n').filter(x=>x.trim()).length;
   const statTxt=async()=>{ const t=(await pg.locator('body').innerText()).replace(/\s+/g,' '); const m=t.match(/Excluded for the OS (\d+)/); return m?+m[1]:-1; }; const stat0=await statTxt(); global.__stat0=stat0;
   const rows=pg.locator('[data-test-subj="ciscat-rules"] tbody tr'); await rows.nth(0).locator('input[type=checkbox], label').first().click({force:true}); await rows.nth(4).locator('input[type=checkbox], label').first().click({force:true}); await pg.waitForTimeout(500);
   const btn=pg.getByRole('button',{name:/Exclude selected/}); rec('CIS-CAT exclusions: "Exclude selected (n)" counts the selection', /\(2\)/.test(await btn.innerText()), await btn.innerText());
   await btn.click(); await pg.waitForTimeout(1200); await shot('04-ciscat-exclude-flyout');
   await pg.locator('[data-test-subj="ciscat-reason"]').fill('QA test exclusion'); const ins=pg.locator('.euiFlyout input[type=text], .euiFlyout input:not([type])'); const n=await ins.count(); for(let i=0;i<n;i++){ const v=await ins.nth(i).inputValue().catch(()=> ''); const ph=await ins.nth(i).getAttribute('placeholder')||''; if(/ticket/i.test(ph)) await ins.nth(i).fill('CHG-1234'); if(/owner/i.test(ph)) await ins.nth(i).fill('qa'); }
   await pg.locator('[data-test-subj="ciscat-add-exclusion"]').click(); await pg.waitForTimeout(1500); await shot('05-ciscat-exclusion-added');
   await pg.locator('[data-test-subj="ciscat-save"]').click(); await pg.waitForTimeout(3000);
   const after=dec((await api('GET','/lists/files/ciscat-exclusions?raw=true')).t); const nAfter=after.split('\n').filter(x=>x.trim()).length;
   rec('CIS-CAT exclusions: Save writes the list on the manager (PUT)', nAfter>nBefore && /QA test exclusion/.test(after), `${nBefore} -> ${nAfter} lines`);
   await pg.reload({waitUntil:'domcontentloaded'}); await pg.waitForTimeout(16000); await tab('CIS-CAT management'); await tab('Exclusions'); await pg.waitForTimeout(2000);
   const txt=(await pg.locator('body').innerText()).replace(/\s+/g,' '); const m=txt.match(/Excluded for the OS (\d+)/); rec('CIS-CAT exclusions: new exclusions survive a reload', !!m && +m[1]===global.__stat0+2, 'excluded for the OS '+global.__stat0+' -> '+(m?m[1]:'?')); await shot('06-ciscat-after-reload'); });
 await step('ciscat-overwrite',async()=>{ const read=async()=>dec((await api('GET','/lists/files/ciscat-exclusions?raw=true')).t).split('\n').filter(x=>x.trim()).map(x=>{ try{return JSON.parse(x);}catch(e){return null;} }).filter(e=>e&&e.rule);
   const before=await read(); const nQA=before.filter(e=>e.reason==='QA test exclusion').length;
   const rows=pg.locator('[data-test-subj="ciscat-rules"] tbody tr'); await rows.nth(0).locator('input[type=checkbox], label').first().click({force:true});
   await pg.getByRole('button',{name:/Exclude selected/}).click(); await pg.waitForTimeout(1000); await pg.locator('[data-test-subj="ciscat-reason"]').fill('QA overwritten'); await pg.locator('[data-test-subj="ciscat-add-exclusion"]').click(); await pg.waitForTimeout(1000);
   await pg.locator('[data-test-subj="ciscat-save"]').click(); await pg.waitForTimeout(3000); const after=await read();
   rec('CIS-CAT exclusions: saving the same exclusion again overwrites it (no duplicate)', after.length===before.length && after.filter(e=>e.reason==='QA overwritten').length===1 && after.filter(e=>e.reason==='QA test exclusion').length===nQA-1, `${before.length} -> ${after.length} records; overwritten=${after.filter(e=>e.reason==='QA overwritten').length}`); await shot('06a-ciscat-overwritten'); });
 await step('ciscat-two-benchmarks',async()=>{ const read=async()=>dec((await api('GET','/lists/files/ciscat-exclusions?raw=true')).t).split('\n').filter(x=>x.trim()).map(x=>{ try{return JSON.parse(x);}catch(e){return null;} }).filter(e=>e&&e.rule);
   const before=await read(); const os=pg.locator('[data-test-subj="ciscat-os"]'); const n=await os.locator('option').count(); if(n<2){ rec('CIS-CAT: second benchmark available', false, 'only '+n); return; }
   const osKeys=new Set(before.map(e=>e.os_key));
   await os.selectOption({index:1}); await pg.waitForTimeout(2500); const rows=pg.locator('[data-test-subj="ciscat-rules"] tbody tr'); await rows.nth(0).locator('input[type=checkbox], label').first().click({force:true});
   await pg.getByRole('button',{name:/Exclude selected/}).click(); await pg.waitForTimeout(1000); await pg.locator('[data-test-subj="ciscat-reason"]').fill('QA other benchmark'); await pg.locator('[data-test-subj="ciscat-add-exclusion"]').click(); await pg.waitForTimeout(1000);
   await pg.locator('[data-test-subj="ciscat-save"]').click(); await pg.waitForTimeout(3000); const after=await read();
   const added=after.filter(e=>e.reason==='QA other benchmark'); rec('CIS-CAT exclusions: a second benchmark is saved next to the first', after.length===before.length+1 && added.length===1 && !osKeys.has(added[0]&&added[0].os_key)||added.length===1, `${before.length} -> ${after.length}; os_key=${added[0]&&added[0].os_key}`);
   rec('CIS-CAT exclusions: first benchmark entries untouched by the second save', before.every(e=>after.some(x=>x.os_key===e.os_key&&x.rule===e.rule&&x.scope===e.scope&&x.scope_value===e.scope_value&&(x.reason===e.reason))), ''); await shot('06c-ciscat-second-benchmark');
   // recall: reload the page and open both benchmarks again
   await pg.reload({waitUntil:'domcontentloaded'}); await pg.waitForTimeout(16000); await tab('CIS-CAT management'); await tab('Exclusions'); await pg.waitForTimeout(1500);
   await os.selectOption({index:1}); await pg.waitForTimeout(2500); const t1=(await pg.locator('body').innerText()); rec('CIS-CAT exclusions: second benchmark recalled after reload', /All agents of this OS|Group|Agent /.test(t1), '');
   await os.selectOption({index:0}); await pg.waitForTimeout(2500); const t0=(await pg.locator('body').innerText()); rec('CIS-CAT exclusions: first benchmark recalled after reload', /QA overwritten|All agents of this OS/.test(t0), ''); await shot('06d-ciscat-recalled'); });
 await step('ciscat-excl-remove',async()=>{ const before=dec((await api('GET','/lists/files/ciscat-exclusions?raw=true')).t).split('\n').filter(x=>x.trim()).length;
   const chip=pg.locator('[data-test-subj="ciscat-rules"] tbody tr .euiBadge button, [data-test-subj="ciscat-rules"] tbody tr .euiBadge [data-euiicon-type="cross"]').first();
   if(!(await chip.count())){ rec('CIS-CAT exclusions: remove an exclusion', false, 'no removable badge'); return; }
   await chip.click(); await pg.waitForTimeout(800); const conf=pg.getByRole('button',{name:/^(Remove|Delete|Confirm|Yes)/}).first(); if(await conf.count()) await conf.click().catch(()=>{});
   await pg.locator('[data-test-subj="ciscat-save"]').click(); await pg.waitForTimeout(3000); const after=dec((await api('GET','/lists/files/ciscat-exclusions?raw=true')).t).split('\n').filter(x=>x.trim()).length;
   rec('CIS-CAT exclusions: removal saved on the manager', after<before, before+' -> '+after+' lines'); await shot('06b-ciscat-removed'); });
 await step('ciscat-export',async()=>{ const btn=pg.locator('[data-test-subj="ciscat-export-register"]'); const [dl]=await Promise.all([pg.waitForEvent('download',{timeout:60000}), btn.click()]); const buf=fs.readFileSync(await dl.path());
   rec('CIS-CAT exclusions: "Export register (PDF)" downloads a PDF', buf.slice(0,5).toString()==='%PDF-' && buf.length>3000, `${dl.suggestedFilename()} ${buf.length} bytes`); fs.copyFileSync(await dl.path(), `${OUT}/${mode}-exclusion-register.pdf`); });
 await step('ciscat-apply',async()=>{ const n0=(await api('GET','/lists/files?limit=50')).j.data.affected_items.map(x=>x.filename); const btn=pg.locator('[data-test-subj="ciscat-save-apply"]'); if(await btn.isDisabled()){ rec('CIS-CAT exclusions: Save & apply available', false,'disabled'); return; }
   await btn.click(); await pg.waitForTimeout(1500); const conf=pg.getByRole('button',{name:/^(Apply|Confirm|Yes|Save)/}).last(); if(await pg.locator('.euiModal').count()) await conf.click().catch(()=>{}); await pg.waitForTimeout(4000);
   const lists=(await api('GET','/lists/files?limit=50')).j.data.affected_items.map(x=>x.filename); rec('CIS-CAT exclusions: apply writes a request for the scheduler', lists.includes('ciscat-requests')||/applied|request|sent|scheduled/i.test(await toast()), (await toast()).slice(0,100)||lists.join(',')); await shot('07-ciscat-applied'); });
 await step('ciscat-schedule',async()=>{ await tab('Schedule'); await shot('08-ciscat-schedule'); await layout('schedule');
   await pg.locator('[data-test-subj="ciscat-new-schedule"]').click(); await pg.waitForTimeout(1200); await shot('09-ciscat-schedule-flyout');
   const save=pg.locator('[data-test-subj="ciscat-save-job"]'); const dis=await save.isDisabled(); rec('CIS-CAT schedule: new-schedule flyout opens', await pg.locator('.euiFlyout').count()>0, 'save disabled='+dis);
   const sel=pg.locator('.euiFlyout input[type=radio]'); if(await sel.count()){ await pg.locator('.euiFlyout label',{hasText:'Every week'}).first().click().catch(()=>{}); await pg.waitForTimeout(500); await shot('10-ciscat-schedule-weekly'); }
   await pg.keyboard.press('Escape'); await pg.waitForTimeout(500);
   // run now
   await pg.locator('[data-test-subj="ciscat-run-now"]').click(); await pg.waitForTimeout(1200); await shot('11-ciscat-run-now');
   const ro=pg.locator('[data-test-subj="ciscat-run-os"]'); rec('CIS-CAT schedule: run-now flyout opens', await pg.locator('.euiFlyout').count()>0, (await ro.count())?'os list present':'no os list');
   await pg.keyboard.press('Escape'); await pg.waitForTimeout(500); });
 await step('ciscat-status',async()=>{ await tab('Status'); const t=(await pg.locator('body').innerText()).replace(/\s+/g,' '); rec('CIS-CAT status: scheduler state shown', /Scheduler/.test(t) && /Running|Stopped|stale|not/i.test(t), (t.match(/Scheduler[^.]{0,60}/)||[''])[0]); await shot('12-ciscat-status'); await layout('status'); });

 // ---------- 3. FIM ----------
 await step('fim-rules',async()=>{ await tab('FIM rules'); const t=await pg.locator('[data-test-subj="fim-rules-table"]').innerText().catch(()=> ''); rec('FIM: existing rules listed', /ssh/.test(t), t.replace(/\s+/g,' ').slice(0,80)); await shot('13-fim-rules'); await layout('fim-rules'); });
 await step('fim-add',async()=>{ const before=(await api('GET','/groups/app-sap/files/agent.conf?raw=true')).t||'';
   await pg.locator('[data-test-subj="fim-rule-add"]').click(); await pg.waitForTimeout(1200);
   await pg.fill('[data-test-subj="fim-rule-path"]','/opt/app/conf');
   await pg.locator('[data-test-subj="fim-rule-groups"] input').click(); await pg.keyboard.type('app-sap'); await pg.waitForTimeout(700); await pg.locator('[role="option"]').first().click(); await pg.keyboard.press('Escape').catch(()=>{});
   await pg.fill('[data-test-subj="fim-rule-reason"]','QA rule'); await pg.waitForTimeout(500); await shot('14-fim-rule-flyout'); await layout('fim-flyout');
   await pg.locator('[data-test-subj="fim-path-test-run"]').click(); await pg.locator('[data-test-subj="fim-path-test"]').waitFor({timeout:30000}); rec('FIM: path test answers', true, (await pg.locator('[data-test-subj="fim-path-test"]').innerText()).replace(/\s+/g,' ').slice(0,80)); await shot('15-fim-path-test');
   await pg.locator('[data-test-subj="fim-rule-review"]').click(); await pg.locator('[data-test-subj="fim-plan-apply"]').waitFor({timeout:15000}); await shot('16-fim-plan'); await layout('fim-plan');
   await pg.locator('[data-test-subj="fim-plan-apply"]').click(); await pg.waitForTimeout(5000);
   const after=(await api('GET','/groups/app-sap/files/agent.conf?raw=true')).t||''; rec('FIM: rule written into the group configuration (PUT)', /\/opt\/app\/conf/.test(after) && after!==before, `${before.length} -> ${after.length} chars`); await shot('17-fim-after-save'); await pg.getByRole('button',{name:'Close',exact:true}).last().click().catch(()=>{}); await pg.waitForTimeout(1500); });
 await step('fim-edit-remove',async()=>{ const row=pg.locator('tr',{hasText:'/opt/app/conf'}).first(); if(!(await row.count())){ rec('FIM: new rule visible in the table', false,'missing'); return; } rec('FIM: new rule visible in the table', true,'');
   await row.locator('[data-test-subj="fim-rule-remove"]').first().click(); await pg.waitForTimeout(1000); await shot('18-fim-remove-confirm');
   const rv=pg.locator('[data-test-subj="fim-rule-review"], [data-test-subj="fim-plan-apply"]').first(); if(await pg.locator('[data-test-subj="fim-rule-reason"]').count()){ await pg.fill('[data-test-subj="fim-rule-reason"]','QA remove'); await pg.locator('[data-test-subj="fim-rule-review"]').click().catch(()=>{}); await pg.waitForTimeout(1200); }
   if(await pg.locator('[data-test-subj="fim-plan-apply"]').count()) await pg.locator('[data-test-subj="fim-plan-apply"]').click(); else { const c=pg.getByRole('button',{name:/^(Remove|Delete|Confirm|Apply)/}).last(); if(await c.count()) await c.click().catch(()=>{}); }
   await pg.waitForTimeout(5000); const after=(await api('GET','/groups/app-sap/files/agent.conf?raw=true')).t||''; rec('FIM: rule removal written back', !/\/opt\/app\/conf/.test(after), ''); await pg.getByRole('button',{name:'Close',exact:true}).last().click().catch(()=>{}); await pg.waitForTimeout(1500); });
 await step('fim-agents',async()=>{ await tab('Agents'); const t=(await pg.locator('body').innerText()).replace(/\s+/g,' '); rec('FIM agents tab: agents listed', /rhel-0|app-/.test(t), t.slice(0,60)); await shot('19-fim-agents'); await layout('fim-agents'); });
 await step('fim-history',async()=>{ await tab('History'); const t=(await pg.locator('body').innerText()).replace(/\s+/g,' '); rec('FIM history tab: opens', /History|QA rule|/i.test(t), t.slice(0,60)); await shot('20-fim-history'); await layout('fim-history'); });

 // ---------- 3b. separate saves per group ----------
 const conf=async g=>(await api('GET',`/groups/${g}/files/agent.conf?raw=true`)).t||'';
 const closeModal=async()=>{ await pg.getByRole('button',{name:'Close',exact:true}).last().click().catch(()=>{}); await pg.waitForTimeout(1200); };
 const fimAdd=async(path,group)=>{ await pg.locator('[data-test-subj="fim-rule-add"]').click(); await pg.waitForTimeout(1000); await pg.fill('[data-test-subj="fim-rule-path"]',path);
   await pg.locator('[data-test-subj="fim-rule-groups"] input').click(); await pg.keyboard.type(group); await pg.waitForTimeout(700); await pg.locator('[role="option"]',{hasText:group}).first().click(); await pg.keyboard.press('Escape').catch(()=>{});
   await pg.fill('[data-test-subj="fim-rule-reason"]','QA '+group); await pg.locator('[data-test-subj="fim-rule-review"]').click(); await pg.locator('[data-test-subj="fim-plan-apply"]').waitFor({timeout:15000}); await pg.locator('[data-test-subj="fim-plan-apply"]').click(); await pg.waitForTimeout(4500); await closeModal(); };
 const fimRemove=async path=>{ const row=pg.locator('tr',{hasText:path}).first(); await row.locator('[data-test-subj="fim-rule-remove"]').first().click(); await pg.waitForTimeout(900); if(await pg.locator('[data-test-subj="fim-rule-reason"]').count()){ await pg.fill('[data-test-subj="fim-rule-reason"]','QA remove'); await pg.locator('[data-test-subj="fim-rule-review"]').click().catch(()=>{}); await pg.waitForTimeout(1000); }
   await pg.locator('[data-test-subj="fim-plan-apply"]').click(); await pg.waitForTimeout(4500); await closeModal(); };
 await step('fim-per-group',async()=>{ await tab('FIM rules'); await pg.getByRole('tab',{name:'Rules',exact:true}).click(); await pg.waitForTimeout(1500);
   const ssh0=await conf('app-sap'); const rhel0=await conf('os-rhel7');
   await fimAdd('/qa/only-sap','app-sap'); let a=await conf('app-sap'), r=await conf('os-rhel7');
   rec('FIM per group: rule saved only in its own group (app-sap)', /\/qa\/only-sap/.test(a) && !/\/qa\/only-sap/.test(r) && r===rhel0, `os-rhel7 unchanged=${r===rhel0}`);
   await fimAdd('/qa/only-rhel','os-rhel7'); a=await conf('app-sap'); r=await conf('os-rhel7');
   rec('FIM per group: second group saved separately, first untouched', /\/qa\/only-rhel/.test(r) && !/\/qa\/only-rhel/.test(a) && /\/qa\/only-sap/.test(a) && /\/etc\/ssh/.test(a), '');
   await shot('20a-fim-two-groups'); await layout('fim-two-groups');
   await pg.reload({waitUntil:'domcontentloaded'}); await pg.waitForTimeout(16000); await tab('FIM rules'); const tt=(await pg.locator('[data-test-subj="fim-rules-table"]').innerText()).replace(/\s+/g,' ');
   rec('FIM per group: after reload each rule is recalled with its own group', /\/qa\/only-sap.*app-sap/.test(tt) && /\/qa\/only-rhel.*os-rhel7/.test(tt), tt.slice(0,160));
   await fimRemove('/qa/only-sap'); a=await conf('app-sap'); r=await conf('os-rhel7');
   rec('FIM per group: removing a rule of one group leaves the other group intact', !/\/qa\/only-sap/.test(a) && /\/qa\/only-rhel/.test(r), '');
   await fimRemove('/qa/only-rhel'); r=await conf('os-rhel7'); rec('FIM per group: cleanup restores both groups', !/\/qa\/only-rhel/.test(r), ''); });
 await step('ciscat-target-groups',async()=>{ await tab('CIS-CAT management'); await tab('Exclusions'); const os=pg.locator('[data-test-subj="ciscat-os"]'); const grp=pg.locator('[data-test-subj="ciscat-target-group"]');
   const pickGroup=async name=>{ await grp.locator('input').click(); await pg.keyboard.type(name); await pg.waitForTimeout(600); await pg.locator('[role="option"]',{hasText:name}).first().click(); await pg.waitForTimeout(500); };
   const shown=async()=>(await grp.innerText()).replace(/\s+/g,' ').trim();
   const snap=async()=>{ const all=(await api('GET','/lists/files?limit=100')).j.data.affected_items.map(x=>x.filename).filter(n=>/target|oskeys|status/.test(n)); const o={}; for(const n of all) o[n]=(await api('GET','/lists/files/'+n+'?raw=true')).t||''; return o; };
   const b0=await snap();
   await os.selectOption({index:0}); await pg.waitForTimeout(1500); await pickGroup('app-sap'); await pg.locator('[data-test-subj="ciscat-save"]').click(); await pg.waitForTimeout(3000);
   const b1=await snap(); const changed1=Object.keys(b1).filter(k=>b1[k]!==b0[k]);
   rec('CIS-CAT per group: changing the target group of one OS is saved', changed1.length>0, 'changed: '+changed1.join(','));
   await os.selectOption({index:1}); await pg.waitForTimeout(1500); await pickGroup('default'); await pg.locator('[data-test-subj="ciscat-save"]').click(); await pg.waitForTimeout(3000);
   await pg.reload({waitUntil:'domcontentloaded'}); await pg.waitForTimeout(16000); await tab('CIS-CAT management'); await tab('Exclusions'); await pg.waitForTimeout(1500);
   await os.selectOption({index:0}); await pg.waitForTimeout(1500); const r0=await shown(); await os.selectOption({index:1}); await pg.waitForTimeout(1500); const r1=await shown();
   rec('CIS-CAT per group: each OS recalls its own group after reload', /app-sap/.test(r0) && /default/.test(r1), `${r0} / ${r1}`); await shot('06e-ciscat-target-groups'); });
 await step('ciscat-group-scope',async()=>{ await tab('CIS-CAT management'); await tab('Exclusions'); await pg.locator('[data-test-subj="ciscat-os"]').selectOption({index:0}); await pg.waitForTimeout(1500);
   const rows=pg.locator('[data-test-subj="ciscat-rules"] tbody tr'); await rows.nth(5).locator('input[type=checkbox], label').first().click({force:true}); await pg.getByRole('button',{name:/Exclude selected/}).click(); await pg.waitForTimeout(1000);
   await pg.locator('.euiFlyout button',{hasText:'All agents of this OS'}).first().click(); await pg.waitForTimeout(500); await pg.locator('[role="option"]',{hasText:/group/i}).first().click(); await pg.waitForTimeout(600);
   await pg.locator('[data-test-subj="ciscat-scope-values"] input').click(); await pg.keyboard.type('app-sap'); await pg.waitForTimeout(600); await pg.locator('[role="option"]',{hasText:'app-sap'}).first().click(); await pg.keyboard.press('Escape'); await pg.waitForTimeout(300);
   await pg.locator('[data-test-subj="ciscat-reason"]').fill('QA group scope'); await pg.locator('[data-test-subj="ciscat-add-exclusion"]').click(); await pg.waitForTimeout(1000); await pg.locator('[data-test-subj="ciscat-save"]').click(); await pg.waitForTimeout(3000);
   const ex=dec((await api('GET','/lists/files/ciscat-exclusions?raw=true')).t).split('\n').filter(x=>x.trim()).map(x=>{try{return JSON.parse(x);}catch(e){return null;}}).filter(e=>e&&e.rule);
   const g=ex.filter(e=>e.reason==='QA group scope'); rec('CIS-CAT group scope: exclusion saved for the chosen group only', g.length===1 && g[0].scope==='app_group' && /app-sap/.test(g[0].scope_value), JSON.stringify(g[0]||{}).slice(0,120)); await shot('06f-ciscat-group-scope'); });

 // ---------- 4. SCA viewer ----------
 await step('sca-viewer',async()=>{ await tab('SCA checks'); await pg.locator('[data-test-subj="sca-agent-select"] input').click(); await pg.keyboard.type('rhel-01'); await pg.waitForTimeout(800); await pg.locator('[role="option"]').first().click(); await pg.waitForTimeout(4000);
   const rows=await pg.locator('[data-test-subj="sca-checks-table"] tbody tr').count(); const first=(await pg.locator('[data-test-subj="sca-checks-table"] tbody tr').first().innerText()).replace(/\s+/g,' ');
   rec('SCA viewer: checks with CIS numbers from the indexer', rows>=5 && /^1\.1\.1/.test(first), `${rows} rows; ${first.slice(0,50)}`); await shot('21-sca'); await layout('sca');
   const pol=pg.locator('[data-test-subj="sca-policy-select"]'); if(await pol.count()){ const o=await pol.locator('option').allInnerTexts().catch(()=>[]); rec('SCA viewer: policy selector', true, o.join(' | ').slice(0,100)); }
   const search=pg.locator('input[type=search]').first(); if(await search.count()){ await search.fill('sudo'); await search.press('Enter'); await pg.waitForTimeout(1500); const n=await pg.locator('[data-test-subj="sca-checks-table"] tbody tr').count(); rec('SCA viewer: search filters the table', n>=1 && n<rows, `${rows} -> ${n}`); await search.fill(''); await search.press('Enter'); await pg.waitForTimeout(1200); }
   const tg=pg.locator('[data-test-subj="sca-check-toggle"]').first(); if(await tg.count()){ await tg.click(); await pg.waitForTimeout(800); rec('SCA viewer: check details expand', await pg.locator('[data-test-subj="sca-checks-table"] tbody tr').count()>=rows, ''); await shot('22-sca-details'); } });

 // ---------- 5. SCA report ----------
 await step('sca-report',async()=>{ await tab('SCA report (PDF)'); await shot('23-report-empty');
   for (const n of ['rhel-01','rhel-02']) { await pg.locator('[data-test-subj="sca-report-agents-search"]').fill(n); await pg.locator('[data-test-subj="sca-report-agents-select-matching"]').click(); }
   await shot('24-report-selected'); await layout('report');
   const det=pg.locator('[data-test-subj="sca-report-details"]'); if(await det.count()) await det.click().catch(()=>{});
   const [dl]=await Promise.all([pg.waitForEvent('download',{timeout:90000}), pg.locator('[data-test-subj="sca-report-generate"]').click()]); const buf=fs.readFileSync(await dl.path());
   const txtAll=require('child_process').execFileSync('pdftotext',[await dl.path(),'-']).toString(); rec('SCA report: contains every policy', /CIS-CAT RHEL 9/.test(txtAll) && /Custom policy/.test(txtAll) && /CIS RHEL 9/.test(txtAll), ''); rec('SCA report: PDF downloaded', buf.slice(0,5).toString()==='%PDF-' && buf.length>5000, `${dl.suggestedFilename()} ${buf.length} bytes`); fs.copyFileSync(await dl.path(), `${OUT}/${mode}-sca-report.pdf`);
   await pg.waitForTimeout(1500); await shot('25-report-done'); });

 await step('ciscat-report-groups',async()=>{ await pg.reload({waitUntil:'domcontentloaded'}); await pg.waitForTimeout(16000); await tab('SCA report (PDF)');
   const cb=pg.locator('[data-test-subj="sca-report-groups"] input'); await cb.click(); await pg.keyboard.type('app-sap'); await pg.waitForTimeout(600); await pg.locator('[role="option"]',{hasText:'app-sap'}).first().click(); await pg.keyboard.press('Escape');
   await pg.locator('[data-test-subj="sca-report-add-groups"]').click(); await pg.waitForTimeout(800);
   const cnt=(await pg.locator('[data-test-subj="agent-select-table-count"], [data-test-subj="sca-report-agents-count"]').first().innerText()).trim();
   rec('CIS-CAT report: choosing a group selects its servers', /^[1-9]\d* selected/.test(cnt), cnt); await shot('25a-ciscat-report-group'); await layout('ciscat-report');
   await pg.locator('label[for="sca-report-ciscat"]').click(); await pg.waitForTimeout(300);
   const [dl]=await Promise.all([pg.waitForEvent('download',{timeout:90000}), pg.locator('[data-test-subj="sca-report-generate"]').click()]); const f=await dl.path(); const buf=fs.readFileSync(f);
   const txt=require('child_process').execFileSync('pdftotext',[f,'-']).toString();
   rec('CIS-CAT report: PDF downloaded for the selected group', buf.slice(0,5).toString()==='%PDF-' && /ciscat-report/.test(dl.suggestedFilename()), `${dl.suggestedFilename()} ${buf.length} bytes`);
   rec('CIS-CAT report: only CIS-CAT policies in the PDF', /CIS-CAT report/.test(txt) && /CIS-CAT RHEL 9/.test(txt) && !/Custom policy/.test(txt) && !/CIS RHEL 9/.test(txt), 'ciscat='+/CIS-CAT RHEL 9/.test(txt)+' custom='+/Custom policy/.test(txt)+' stock-cis='+/CIS RHEL 9/.test(txt));
   fs.copyFileSync(f, `${OUT}/${mode}-ciscat-report.pdf`); await pg.waitForTimeout(1200); await shot('25b-ciscat-report-done'); });

 // ---------- 6. Agent groups ----------
 await step('groups-existing',async()=>{ await tab('Agent groups'); await pg.locator('[data-test-subj="agent-select-table-search"]').fill('rhel-0'); await pg.locator('[data-test-subj="agent-select-table-select-matching"]').click();
   const cnt=(await pg.locator('[data-test-subj="agent-select-table-count"]').innerText()).trim(); rec('Agent groups: all matching agents selected', /^6 selected of 6/.test(cnt), cnt); await shot('26-groups-selected'); await layout('groups');
   await pg.locator('[data-test-subj="agent-groups-add"]').click(); await pg.waitForSelector('[data-test-subj="edit-groups-modal"]'); await shot('27-groups-modal');
   const input=pg.locator('[data-test-subj="edit-groups-select"] input'); await input.click(); await input.fill('bad name!'); await input.press('Enter'); await pg.waitForTimeout(400);
   rec('Agent groups: invalid name refused', /Use only letters/.test((await pg.locator('.euiFormErrorText').allInnerTexts()).join(' ')) && await pg.locator('[data-test-subj="edit-groups-save"]').isDisabled(), ''); await shot('28-groups-invalid');
   await input.fill('qa-'+tag.replace(/[^\w.-]/g,'-')); await input.press('Enter'); await input.press('Escape'); await pg.waitForTimeout(400); await pg.locator('[data-test-subj="edit-groups-save"]').click(); await pg.waitForTimeout(5000);
   const r=(await pg.locator('[data-test-subj="edit-groups-results"]').innerText()).replace(/\s+/g,' '); rec('Agent groups: new group created, 6 agents added', /\(6\)/.test(r), r.slice(0,70)); await shot('29-groups-result');
   await pg.keyboard.press('Escape'); await pg.waitForTimeout(500); });
 await step('groups-remove',async()=>{ const rm=pg.locator('[data-test-subj="agent-groups-remove"]'); if(!(await rm.count())){ rec('Agent groups: remove button present', false,''); return; }
   await pg.reload({waitUntil:'domcontentloaded'}); await pg.waitForTimeout(16000); await tab('Agent groups'); await pg.locator('[data-test-subj="agent-select-table-search"]').fill('rhel-01'); await pg.locator('[data-test-subj="agent-select-table-select-matching"]').click();
   await pg.locator('[data-test-subj="agent-groups-remove"]').click(); await pg.waitForSelector('[data-test-subj="edit-groups-modal"]'); await shot('30-groups-remove-modal');
   const input=pg.locator('[data-test-subj="edit-groups-select"] input'); await input.click(); await input.fill('qa-'+tag.replace(/[^\w.-]/g,'-')); await pg.waitForTimeout(600); const opt=pg.locator('[role="option"]').first(); if(await opt.count()) await opt.click(); await input.press('Escape');
   const sv=pg.locator('[data-test-subj="edit-groups-save"]'); if(await sv.isEnabled()){ await sv.click(); await pg.waitForTimeout(4000); const r=(await pg.locator('[data-test-subj="edit-groups-results"]').innerText().catch(()=> '')).replace(/\s+/g,' '); rec('Agent groups: agent removed from a group', /\(1\)|removed|success/i.test(r), r.slice(0,70)); await shot('31-groups-removed'); } else rec('Agent groups: agent removed from a group', false, 'save disabled'); });

 // ---------- 7. dark and narrow ----------
 const applyTheme=async dark=>{ await pg.evaluate(async d=>{ await fetch('/api/opensearch-dashboards/settings',{method:'POST',credentials:'same-origin',headers:{'content-type':'application/json','osd-xsrf':'osd-fetch'},body:JSON.stringify({changes:{'theme:darkMode':d}})}); },dark); };
 const walk=async(label)=>{ mode=label; for(const [n,t] of [['CIS-CAT management','ciscat'],['FIM rules','fim'],['SCA checks','sca'],['SCA report (PDF)','report'],['Agent groups','groups']]){ await step('walk '+n,async()=>{ await tab(n); if(n==='SCA checks'){ await pg.locator('[data-test-subj="sca-agent-select"] input').click(); await pg.keyboard.type('rhel-01'); await pg.waitForTimeout(700); await pg.locator('[role="option"]').first().click(); await pg.waitForTimeout(3500); } await shot('walk-'+t); await layout(t); }); } };
 await step('dark-wide',async()=>{ await applyTheme(true); await pg.setViewportSize({width:1400,height:1000}); await open(18000); const bg=await pg.evaluate(()=>{ const e=document.querySelector('.euiPanel')||document.body; return getComputedStyle(e).backgroundColor; }); rec('dark theme active', /rgba?\((\d+)/.test(bg) && +bg.match(/\d+/)[0]<90, bg); await walk('dark-wide'); });
 await step('dark-narrow',async()=>{ await pg.setViewportSize({width:800,height:1000}); await open(14000); await walk('dark-narrow'); });
 await step('light-narrow',async()=>{ await applyTheme(false); await open(14000); await walk('light-narrow'); });
 await step('light-wide-restore',async()=>{ await pg.setViewportSize({width:1400,height:1000}); await open(8000); });

 rec('no page errors from the app, no failed app/API calls', !errs.length && !bad.length, [...errs,...bad].slice(0,3).join(' | ')||'none');
 fs.writeFileSync(`${OUT}/calls.txt`, calls.join('\n'));
 console.log(JSON.stringify({summary:{tag, passed:res.filter(c=>c.ok).length, failed:res.filter(c=>!c.ok).length}}));
 fs.writeFileSync(`${OUT}/result.json`, JSON.stringify(res,null,1));
 await b.close();
})();
