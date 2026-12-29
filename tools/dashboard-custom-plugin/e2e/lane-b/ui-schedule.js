// Lane B: create a ONCE schedule from the app against the REAL manager. usage: node ui-schedule.js <YYYY-MM-DD> <HH:MM> <name>
const { chromium } = require('/opt/node-tools/node_modules/playwright'); const fs = require('fs');
const [u, p] = fs.readFileSync('/tmp/claude-0/s/341792579304/scratchpad/idx5/cred.txt', 'utf8').trim().split('\n');
const [date, time, name] = process.argv.slice(2);
(async () => {
  const b = await chromium.launch({ args: ['--no-sandbox', '--no-proxy-server'] });
  const pg = await (await b.newContext({ viewport: { width: 1400, height: 1000 } })).newPage(); pg.setDefaultTimeout(30000);
  await pg.goto('http://127.0.0.1:5601/app/login', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(4000);
  await pg.fill('input[data-test-subj="user-name"]', u); await pg.fill('input[data-test-subj="password"]', p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000);
  await pg.goto('http://127.0.0.1:5601/app/wazuh-custom-tabs', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(20000);
  await pg.getByRole('tab', { name: 'CIS-CAT management', exact: true }).first().click(); await pg.waitForTimeout(2000);
  await pg.locator('[data-test-subj="ciscat-tab-schedule"]').click(); await pg.waitForTimeout(2500);
  await pg.locator('[data-test-subj="ciscat-new-schedule"]').click(); await pg.waitForTimeout(1500);
  const fl = pg.locator('.euiFlyout');
  await fl.getByLabel('Name').fill(name);
  await fl.locator('label[for="ciscat-type-once"]').click();
  await fl.getByLabel('Date').fill(date); await fl.getByLabel('Time').fill(time);
  await pg.screenshot({ path: '/tmp/schedule.png' });
  await pg.locator('[data-test-subj="ciscat-save-job"]').click(); await pg.waitForTimeout(3000);
  console.log('toasts:', (await pg.locator('.euiToast').allInnerTexts()).join(' | ').replace(/\s+/g, ' ').slice(0, 250));
  console.log('rows:', (await pg.locator('[data-test-subj="ciscat-schedules"] tbody tr').allInnerTexts()).map(t => t.replace(/\s+/g, ' ')).join(' || ').slice(0, 400));
  await b.close();
})();
