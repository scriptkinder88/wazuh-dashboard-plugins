// Inventory of every control of the app, per tab and sub-tab, plus a click on each harmless button.
// usage: node inventory.js <tag> <outdir>   -> <outdir>/<tag>/inventory.json (+ printed summary)
const { chromium } = require('/opt/node-tools/node_modules/playwright'); const fs=require('fs');
const [u,p]=fs.readFileSync(__dirname+'/cred.txt','utf8').trim().split('\n');
const tag=process.argv[2]||'x'; const OUT=(process.argv[3]||'/tmp/ft')+'/'+tag; fs.mkdirSync(OUT,{recursive:true});
const BASE='http://127.0.0.1:5601';
const SKIP=/^(restore|save|apply|remove|delete|add |add$|generate|export|create|run now|exclude|save and apply|add rule|add exclusion|new schedule|new)/i; // actions that change data or download: covered by fulltest.js
(async()=>{
 const b=await chromium.launch({args:['--no-sandbox','--no-proxy-server']}); const pg=await (await b.newContext({viewport:{width:1400,height:1000}})).newPage();
 pg.setDefaultTimeout(3500); const errs=[]; pg.on('pageerror',e=>{ if(/wazuhCustomTabs/.test(e.stack||'')) errs.push(e.message.slice(0,120)); });
 await pg.goto(BASE+'/app/login',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(4000);
 await pg.fill('input[data-test-subj="user-name"]',u); await pg.fill('input[data-test-subj="password"]',p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000);
 await pg.goto(BASE+'/app/wazuh-custom-tabs',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(18000);
 const inv={}; const clicks=[];
 const collect=async()=>pg.evaluate(()=>{ const root=document.querySelector('[data-test-subj="wazuh-custom-tabs"], main, .euiPage')||document.body;
   return [...root.querySelectorAll('button, input, select, textarea, [role=tab], [role=combobox], [role=radio], [role=switch], a[href]')].filter(e=>{const r=e.getBoundingClientRect(); return r.width>0&&r.height>0;}).map(e=>({t:e.tagName.toLowerCase(), s:e.getAttribute('data-test-subj')||'', a:e.getAttribute('aria-label')||'', x:(e.innerText||e.value||e.getAttribute('placeholder')||'').replace(/\s+/g,' ').trim().slice(0,40), d:!!e.disabled})); });
 const clickHarmless=async(where)=>{ const btns=pg.locator('main button:not([role=tab]):not([role=combobox]):not(.euiFlyout button):visible, .euiPage button:not([role=tab]):not([role=combobox]):visible'); const n=Math.min(await btns.count(),40);
   for(let i=0;i<n;i++){ const bt=btns.nth(i); const txt=((await bt.innerText({timeout:1500}).catch(()=>''))||(await bt.getAttribute('aria-label',{timeout:1500}).catch(()=>''))||'').replace(/\s+/g,' ').trim(); if(!txt||SKIP.test(txt)||(await bt.isDisabled({timeout:1500}).catch(()=>true))) continue;
     const before=errs.length; try{ await bt.click({timeout:4000}); await pg.waitForTimeout(500); }catch(e){ clicks.push({where,txt,ok:false,why:'click failed'}); continue; }
     const bad=await pg.locator('.euiToast--danger').count(); clicks.push({where,txt,ok:bad===0&&errs.length===before,why:bad?'error toast':''}); await pg.keyboard.press('Escape').catch(()=>{}); await pg.waitForTimeout(300); } };
 const TABS={'CIS-CAT management':['Exclusions','Schedule','Status'],'FIM rules':['Rules','Agents','History'],'SCA checks':[],'SCA report (PDF)':[],'Agent groups':[]};
 for(const [t,subs] of Object.entries(TABS)){ await pg.getByRole('tab',{name:t,exact:true}).first().click(); await pg.waitForTimeout(2500);
   if(!subs.length){ inv[t]=await collect(); await pg.evaluate(()=>window.scrollTo(0,0)); await pg.screenshot({path:`${OUT}/view-${t.replace(/\W+/g,'_')}.png`}); await clickHarmless(t); continue; }
   for(const s of subs){ await pg.getByRole('tab',{name:s,exact:true}).first().click(); await pg.waitForTimeout(1800); inv[t+' > '+s]=await collect(); await pg.evaluate(()=>window.scrollTo(0,0)); await pg.screenshot({path:`${OUT}/view-${(t+'_'+s).replace(/\W+/g,'_')}.png`}); await clickHarmless(t+' > '+s); } }
 fs.writeFileSync(`${OUT}/inventory.json`,JSON.stringify({inv,clicks,errs},null,1));
 const total=Object.values(inv).reduce((n,l)=>n+l.length,0); const bad=clicks.filter(c=>!c.ok);
 console.log(JSON.stringify({inventory:{tag,views:Object.keys(inv).length,controls:total,clicked:clicks.length,clickProblems:bad.length,pageErrors:errs.length,bad:bad.slice(0,5)}}));
 await b.close();
})();
