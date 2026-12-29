const { chromium } = require('/opt/node-tools/node_modules/playwright'); const fs = require('fs');
const [u, p] = fs.readFileSync('/tmp/claude-0/s/341792579304/scratchpad/idx5/cred.txt', 'utf8').trim().split('\n');
(async () => {
  const b = await chromium.launch({ args: ['--no-sandbox', '--no-proxy-server'] });
  const pg = await (await b.newContext({ viewport: { width: 1400, height: 1000 }, acceptDownloads: true })).newPage(); pg.setDefaultTimeout(60000);
  pg.on('response', async r => { if (/reports\/sca/.test(r.url())) { console.log('RESPONSE', r.status(), r.headers()['content-type'], (r.status() >= 400 ? (await r.text()).slice(0, 300) : '')); } });
  await pg.goto('http://127.0.0.1:5601/app/login', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(4000);
  await pg.fill('input[data-test-subj="user-name"]', u); await pg.fill('input[data-test-subj="password"]', p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000);
  await pg.goto('http://127.0.0.1:5601/app/wazuh-custom-tabs', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(20000);
  await pg.getByRole('tab', { name: 'SCA report (PDF)', exact: true }).first().click(); await pg.waitForTimeout(3000);
  await pg.locator('[data-test-subj="sca-report-agents-search"]').fill('rhel9-01'); await pg.locator('[data-test-subj="sca-report-agents-select-matching"]').click();
  await pg.locator('label[for="sca-report-ciscat"]').click();
  await pg.locator('[data-test-subj="sca-report-generate"]').click(); await pg.waitForTimeout(45000);
  console.log('PAGE:', (await pg.locator('[data-test-subj="sca-report"]').innerText()).replace(/\s+/g, ' ').slice(0, 400));
  await b.close();
})();
