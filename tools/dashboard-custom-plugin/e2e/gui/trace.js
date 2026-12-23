const { chromium } = require('playwright'); const fs=require('fs');
const [u,p]=fs.readFileSync(__dirname+'/cred.txt','utf8').trim().split('\n');
(async()=>{
 const b=await chromium.launch({args:['--no-sandbox','--no-proxy-server']});
 const c=await b.newContext({ignoreHTTPSErrors:true,viewport:{width:1500,height:1000}});
 const pg=await c.newPage();
 await pg.goto('http://127.0.0.1:5601/app/login',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(4000);
 await pg.fill('input[data-test-subj="user-name"]',u); await pg.fill('input[data-test-subj="password"]',p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000);
 let t0=Date.now(); const seq=[];
 pg.on('response',async r=>{ const url=r.url(); if(/\/api\/(request|login)/.test(url)){ let body=''; try{body=(r.request().postData()||'').match(/"path":"[^"]*"/)?.[0]||(r.request().postData()||'').slice(0,50)}catch(e){}; let h=await r.headerValue('set-cookie').catch(()=>null); seq.push(`${((Date.now()-t0)/1000).toFixed(1)}s ${r.status()} ${url.replace('http://127.0.0.1:5601','')} ${body} ${h?('SET-COOKIE '+h.split('=')[0]):''}`); }});
 await pg.goto('http://127.0.0.1:5601/app/wazuh-custom-tabs',{waitUntil:'domcontentloaded'}); await pg.waitForTimeout(14000);
 console.log('--- first load'); console.log(seq.join('\n')); seq.length=0; t0=Date.now();
 await pg.getByRole('button',{name:/Reload/}).first().click(); await pg.waitForTimeout(6000);
 console.log('--- reload'); console.log(seq.join('\n').slice(0,2500));
 console.log('cookies:',(await c.cookies()).map(x=>x.name+(x.secure?'(secure)':'')+(x.httpOnly?'(http)':'')).join(', '));
 await b.close();
})();
