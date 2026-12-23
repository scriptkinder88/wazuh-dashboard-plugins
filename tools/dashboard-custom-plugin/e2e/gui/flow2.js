const { chromium } = require('playwright'); const fs=require('fs');
const [u,p]=fs.readFileSync(__dirname+'/cred.txt','utf8').trim().split('\n');
const mode=process.argv[2]||'os';
(async()=>{
 const b=await chromium.launch({args:['--no-sandbox','--no-proxy-server']});
 const c=await b.newContext({ignoreHTTPSErrors:true,viewport:{width:1500,height:1000}});
 const pg=await c.newPage(); const calls=[];
 pg.on('response',async r=>{ if(/\/api\/request/.test(r.url())){ const d=r.request().postData()||''; if(/"method":"(PUT|POST|DELETE)"/.test(d)) calls.push(r.status()+' '+d.slice(0,150)); }});
 await pg.goto('http://127.0.0.1:5601/app/login',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(4000);
 await pg.fill('input[data-test-subj="user-name"]',u); await pg.fill('input[data-test-subj="password"]',p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000);
 await pg.goto('http://127.0.0.1:5601/app/wazuh-custom-tabs',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(14000);
 await pg.getByRole('tab',{name:'Schedule'}).first().click(); await pg.waitForTimeout(2000);
 await pg.getByRole('button',{name:/Run now/}).first().click(); await pg.waitForTimeout(2000);
 const fly=pg.locator('.euiFlyout');
 if(mode==='groups'){ await fly.getByText('Agent groups',{exact:true}).click(); await pg.waitForTimeout(500); await fly.locator('[data-test-subj=comboBoxSearchInput]').first().click(); await pg.waitForTimeout(500); await pg.getByRole('option',{name:/app-sap/}).first().click(); }
 if(mode==='agents'){ await fly.getByText('Agents',{exact:true}).click(); await pg.waitForTimeout(500); await fly.locator('[data-test-subj=comboBoxSearchInput]').first().click(); await pg.waitForTimeout(500); await pg.getByRole('option').first().click(); }
 if(process.env.WAVE){ const n=fly.locator('input[type=number]'); await n.nth(0).fill(process.env.WAVE); await n.nth(1).fill(process.env.PAUSE||'1'); }
 await pg.screenshot({path:'flow-'+mode+'-flyout.png'});
 await fly.locator('[data-test-subj=ciscat-save-job]').click(); await pg.waitForTimeout(5000);
 await pg.screenshot({path:'flow-'+mode+'-after.png'});
 const toasts=await pg.locator('.euiToast').allInnerTexts(); console.log('toasts:',toasts.join(' / ').replace(/\s+/g,' '));
 console.log('writes:\n'+calls.join('\n'));
 await b.close();
})();
