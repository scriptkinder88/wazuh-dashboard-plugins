// Lane B: "Run now" from the app against the REAL manager. usage: node ui-run-now.js [all|<text of the OS option>]
const { chromium } = require('/opt/node-tools/node_modules/playwright'); const fs = require('fs');
const [u, p] = fs.readFileSync('/tmp/claude-0/s/341792579304/scratchpad/idx5/cred.txt', 'utf8').trim().split('\n');
const osText = process.argv[2];
(async () => {
  const b = await chromium.launch({ args: ['--no-sandbox', '--no-proxy-server'] });
  const pg = await (await b.newContext({ viewport: { width: 1400, height: 1000 } })).newPage(); pg.setDefaultTimeout(30000);
  await pg.goto('http://127.0.0.1:5601/app/login', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(4000);
  await pg.fill('input[data-test-subj="user-name"]', u); await pg.fill('input[data-test-subj="password"]', p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000);
  await pg.goto('http://127.0.0.1:5601/app/wazuh-custom-tabs', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(20000);
  await pg.getByRole('tab', { name: 'CIS-CAT management', exact: true }).first().click(); await pg.waitForTimeout(2000);
  await pg.locator('[data-test-subj="ciscat-tab-schedule"]').click(); await pg.waitForTimeout(2500);
  await pg.locator('[data-test-subj="ciscat-run-now"]').click(); await pg.waitForTimeout(1500);
  if (osText && osText !== 'all') { const combo = pg.locator('[data-test-subj="ciscat-run-os"] input'); await combo.click(); const t = pg.locator('.euiComboBoxOption', { hasText: osText }).first(); if (!(await t.count())) { console.log('OS option not found'); process.exit(2); } await t.click(); await pg.waitForTimeout(500); }
  await pg.locator('[data-test-subj="ciscat-save-job"]').click(); await pg.waitForTimeout(3000);
  console.log('toasts:', (await pg.locator('.euiToast').allInnerTexts()).join(' | ').replace(/\s+/g, ' ').slice(0, 250));
  await b.close();
})();
