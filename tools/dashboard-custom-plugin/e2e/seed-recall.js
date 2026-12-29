// usage: node seed-recall.js seed|recall <tag>
// seed: saves, through the UI, an exclusion, a target group per OS and a FIM rule in a group. recall: checks they are all shown again, then overwrites one and saves.
const { chromium } = require('/opt/node-tools/node_modules/playwright'); const fs=require('fs');
const [u,p]=fs.readFileSync(__dirname+'/cred.txt','utf8').trim().split('\n'); const mode=process.argv[2], tag=process.argv[3]||'x'; const BASE='http://127.0.0.1:5601', API='http://127.0.0.1:8090';
const out=[]; const rec=(n,ok,d='')=>{ out.push(ok); console.log(JSON.stringify({step:n,ok:!!ok,detail:String(d).slice(0,160)})); };
(async()=>{
 const b=await chromium.launch({args:['--no-sandbox','--no-proxy-server']}); const pg=await (await b.newContext({viewport:{width:1400,height:1000}})).newPage();
 await pg.goto(BASE+'/app/login',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(4000);
 await pg.fill('input[data-test-subj="user-name"]',u); await pg.fill('input[data-test-subj="password"]',p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000);
 await pg.goto(BASE+'/app/wazuh-custom-tabs',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(18000);
 const tab=async n=>{ await pg.getByRole('tab',{name:n,exact:true}).first().click(); await pg.waitForTimeout(2200); };
 const os=pg.locator('[data-test-subj="ciscat-os"]'), grp=pg.locator('[data-test-subj="ciscat-target-group"]');
 const pickGroup=async name=>{ await grp.locator('input').click(); await pg.keyboard.type(name); await pg.waitForTimeout(600); await pg.locator('[role="option"]',{hasText:name}).first().click(); await pg.waitForTimeout(400); };
 const addExcl=async(row,reason)=>{ const rows=pg.locator('[data-test-subj="ciscat-rules"] tbody tr'); await rows.nth(row).locator('input[type=checkbox], label').first().click({force:true}); await pg.getByRole('button',{name:/Exclude selected/}).click(); await pg.waitForTimeout(900); await pg.locator('[data-test-subj="ciscat-reason"]').fill(reason); await pg.locator('[data-test-subj="ciscat-add-exclusion"]').click(); await pg.waitForTimeout(800); await pg.locator('[data-test-subj="ciscat-save"]').click(); await pg.waitForTimeout(3000); };
 if(mode==='seed'){
   await tab('CIS-CAT management'); await tab('Exclusions'); await os.selectOption({index:0}); await pg.waitForTimeout(1500);
   await addExcl(4,'UPG seed '+tag); await pickGroup('app-sap'); await pg.locator('[data-test-subj="ciscat-save"]').click(); await pg.waitForTimeout(3000);
   await os.selectOption({index:1}); await pg.waitForTimeout(1500); await addExcl(1,'UPG seed ubuntu '+tag); await pickGroup('default'); await pg.locator('[data-test-subj="ciscat-save"]').click(); await pg.waitForTimeout(3000);
   await tab('FIM rules'); await pg.getByRole('tab',{name:'Rules',exact:true}).click(); await pg.waitForTimeout(1200);
   await pg.locator('[data-test-subj="fim-rule-add"]').click(); await pg.waitForTimeout(900); await pg.fill('[data-test-subj="fim-rule-path"]','/upg/seed'); await pg.locator('[data-test-subj="fim-rule-groups"] input').click(); await pg.keyboard.type('os-rhel7'); await pg.waitForTimeout(600); await pg.locator('[role="option"]',{hasText:'os-rhel7'}).first().click(); await pg.keyboard.press('Escape');
   await pg.fill('[data-test-subj="fim-rule-reason"]','UPG seed'); await pg.locator('[data-test-subj="fim-rule-review"]').click(); await pg.locator('[data-test-subj="fim-plan-apply"]').waitFor(); await pg.locator('[data-test-subj="fim-plan-apply"]').click(); await pg.waitForTimeout(4500); await pg.getByRole('button',{name:'Close',exact:true}).last().click().catch(()=>{});
   const ex=(await (await fetch(API+'/lists/files/ciscat-exclusions?raw=true')).text()); rec('seed: exclusions stored', ex.split('\n').filter(x=>x.trim()).length>=7, ''); const c=await (await fetch(API+'/groups/os-rhel7/files/agent.conf?raw=true')).text(); rec('seed: FIM rule stored in its group', /\/upg\/seed/.test(c), '');
 } else {
   await tab('CIS-CAT management'); await tab('Exclusions'); await os.selectOption({index:0}); await pg.waitForTimeout(2000);
   let t=(await pg.locator('body').innerText()).replace(/\s+/g,' '); rec('recall: first benchmark shows the saved exclusion', /All agents of this OS/.test(t) && /Excluded for the OS \d+/.test(t), '');
   rec('recall: first OS keeps its target group', /app-sap/.test((await grp.innerText())), (await grp.innerText()).replace(/\s+/g,' '));
   await os.selectOption({index:1}); await pg.waitForTimeout(2000); rec('recall: second OS keeps its target group', /default/.test(await grp.innerText()), (await grp.innerText()).replace(/\s+/g,' '));
   const readEx=async()=>{ const x=await (await fetch(API+'/lists/files/ciscat-exclusions?raw=true')).text(); return x.split('\n').filter(l=>l.trim()).map(l=>{try{return JSON.parse(Buffer.from(l.split(':').slice(1).join(':'),'base64').toString());}catch(e){return null;}}).filter(e=>e&&e.rule); };
   const before=await readEx(); await os.selectOption({index:0}); await pg.waitForTimeout(1500); await addExcl(4,'UPG overwritten '+tag); const after=await readEx();
   rec('recall: overwriting after the upgrade replaces the entry (no duplicate)', after.length===before.length && after.some(e=>/UPG overwritten/.test(e.reason)) && !after.some(e=>/^UPG seed [^u]/.test(e.reason)&&e.os_key===before.find(x=>/^UPG seed [^u]/.test(x.reason)).os_key&&e.rule===before.find(x=>/^UPG seed [^u]/.test(x.reason)).rule), before.length+' -> '+after.length);
   await tab('FIM rules'); await pg.getByRole('tab',{name:'Rules',exact:true}).click(); await pg.waitForTimeout(1500); const ft=(await pg.locator('[data-test-subj="fim-rules-table"]').innerText()).replace(/\s+/g,' '); rec('recall: FIM rule of its group is shown', /\/upg\/seed/.test(ft)&&/os-rhel7/.test(ft), ft.slice(0,100));
 }
 console.log(JSON.stringify({summary:{mode,tag,passed:out.filter(Boolean).length,failed:out.filter(x=>!x).length}})); await b.close();
})();
