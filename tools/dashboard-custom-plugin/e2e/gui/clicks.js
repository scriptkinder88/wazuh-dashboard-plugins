const { chromium } = require('playwright'); const fs=require('fs');
const [u,p]=fs.readFileSync(__dirname+'/cred.txt','utf8').trim().split('\n');
const log=(...a)=>console.log(...a);
(async()=>{
 const b=await chromium.launch({args:['--no-sandbox','--no-proxy-server']});
 const c=await b.newContext({ignoreHTTPSErrors:true,viewport:{width:1500,height:1000},acceptDownloads:true});
 const pg=await c.newPage(); let errs=[], reqs=[];
 await pg.goto('http://127.0.0.1:5601/app/login',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(4000);
 await pg.fill('input[data-test-subj="user-name"]',u); await pg.fill('input[data-test-subj="password"]',p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000);
 pg.on('pageerror',e=>errs.push('pageerror '+e.message.slice(0,200)));
 pg.on('response',async r=>{ if(/\/api\/request/.test(r.url())){ let b=''; try{b=r.request().postData()||''}catch(e){}; reqs.push(r.status()+' '+(b.match(/"(method|path)":"[^"]*"/g)||[]).join(' ').slice(0,110)); }});
 await pg.goto('http://127.0.0.1:5601/app/wazuh-custom-tabs',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(15000);
 async function step(name,fn){ errs=[];reqs=[]; let res='ok'; try{ await fn(); await pg.waitForTimeout(2500);}catch(e){res='FAIL '+e.message.split('\n')[0].slice(0,120)}
   const bad=reqs.filter(r=>!r.startsWith('2')); const toast=await pg.locator('.euiToast__title, .euiCallOut--danger').allInnerTexts().catch(()=>[]);
   log((res==='ok'&&!errs.length&&!bad.length&&!toast.some(t=>/error|fail/i.test(t))?'PASS':'CHECK').padEnd(6),name.padEnd(44),res,'| api',reqs.length,'| bad',bad.length?bad.join(';'):'-','| toasts',toast.join('/').slice(0,80)||'-', errs.join(';').slice(0,100)); }
 const click=(sel,opts)=>pg.locator(sel).first().click({timeout:6000,...opts});
 const tab=async n=>{ const c=pg.locator('.euiModal button:has-text("Cancel")'); if(await c.count()) await c.first().click().catch(()=>{}); await pg.getByRole('tab',{name:n,exact:false}).first().click({timeout:6000}); };
 // top tabs
 await step('tab CIS-CAT management',()=>tab('CIS-CAT management'));
 await step('Reload',()=>pg.getByRole('button',{name:/Reload/}).first().click());
 for(const r of ['30 days','1 year','90 days']) await step('range '+r,()=>pg.getByText(r,{exact:true}).first().click({timeout:6000}));
 await step('Show data (expand)',()=>pg.getByText('Show data').first().click());
 await step('benchmark select (all benchmarks)',async()=>{ const s=pg.locator('select').first(); const o=await s.locator('option').allInnerTexts(); log('       options:',o.join(' | ')); await s.selectOption({index:1}); });
 await step('benchmark back to All',()=>pg.locator('select').first().selectOption({index:0}));
 await step('tab Exclusions',()=>tab('Exclusions'));
 const sels=await pg.locator('select').count(); log('       selects on page:',sels);
 for(let i=1;i<sels;i++){ const s=pg.locator('select').nth(i); const lab=await s.getAttribute('aria-label')||await s.getAttribute('id')||('#'+i); const n=await s.locator('option').count(); if(n>1) await step('select '+lab+' ('+n+' opts)',async()=>{ await s.selectOption({index:Math.min(1,n-1)}); await s.selectOption({index:0}); }); }
 await step('filter box types',()=>pg.getByPlaceholder(/CIS number or title/).fill('ssh'));
 await step('filter box clears',()=>pg.getByPlaceholder(/CIS number or title/).fill(''));
 await step('tick first control row',async()=>{ await pg.locator('table input[type=checkbox], .euiTable input[type=checkbox]').nth(1).check({timeout:5000}); });
 await step('Exclude selected (opens dialog)',()=>pg.getByRole('button',{name:/Exclude selected/}).first().click({timeout:4000}));
 log('       dialog text:',(await pg.locator('.euiModal, .euiFlyout').first().innerText().catch(()=>'none')).replace(/\s+/g,' ').slice(0,260));
 await step('dialog: fill reason/ticket',async()=>{ const inp=pg.locator('.euiFlyout input[type=text], .euiFlyout textarea'); const n=await inp.count(); for(let i=0;i<n;i++) await inp.nth(i).fill(['Not applicable to our build','CHG-1234','secops'][i]||'x'); log('       dialog fields:',n); });
 await step('dialog: Add exclusion',()=>pg.getByRole('button',{name:/Add exclusion/}).first().click({timeout:4000}));
 await step('Save (stores exclusions on manager)',()=>pg.getByRole('button',{name:/^Save/}).first().click({timeout:6000}));
 await step('Apply',()=>pg.getByRole('button',{name:/^Apply/}).first().click({timeout:6000}));
 const confirm=pg.locator('.euiModal').getByRole('button',{name:/Confirm|Yes|Apply|OK/}); if(await confirm.count()) await step('confirm dialog',()=>confirm.first().click());
 const cancel=pg.locator('.euiModal').getByRole('button',{name:/Cancel|Close/}); if(await cancel.count()) await cancel.first().click().catch(()=>{});
 const dl=pg.waitForEvent('download',{timeout:20000}).catch(()=>null);
 await step('Export register (PDF)',async()=>{ await pg.getByRole('button',{name:/Export register/}).first().click({timeout:4000}); const d=await dl; log('       download:', d? d.suggestedFilename():'none (needs customised wazuh plugin: expected)'); });
 await pg.screenshot({path:'clicks-exclusions.png'});
 await step('tab Schedule',()=>tab('Schedule'));
 const btns=await pg.getByRole('button').allInnerTexts(); log('       buttons on Schedule:',btns.filter(x=>x.trim()).join(' | ').slice(0,300));
 await pg.screenshot({path:'clicks-schedule.png'});
 for(const n of ['Save','Apply']) { const bt=pg.getByRole('button',{name:new RegExp('^'+n)}); if(await bt.count()) await step('Schedule '+n,()=>bt.first().click({timeout:4000})); }
 const cbs=await pg.locator('input[type=checkbox],input[type=radio],input[type=number],input[type=time]').count(); log('       schedule inputs:',cbs);
 await step('tab Status',()=>tab('Status')); await pg.screenshot({path:'clicks-status.png'});
 log('       Status text:',(await pg.innerText('body')).replace(/\s+/g,' ').slice(-260));
 await step('Status buttons',async()=>{ for(const n of await pg.getByRole('button',{name:/Refresh|Reload|Run|Check/}).all()) await n.click({timeout:3000}).catch(()=>{}); });
 await step('top tab FIM rules',()=>tab('FIM rules')); await pg.screenshot({path:'clicks-fim.png'});
 const sub=await pg.getByRole('tab').allInnerTexts(); log('       tabs now:',sub.join(' | '));
 for(const t of ['Rules','Agents','History']) await step('FIM sub-tab '+t,()=>tab(t));
 const fb=await pg.getByRole('button').allInnerTexts(); log('       buttons in FIM:',fb.filter(x=>x.trim()).join(' | ').slice(0,400));
 await b.close();
})();
