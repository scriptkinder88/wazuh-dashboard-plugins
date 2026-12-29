// Lane B: exclude controls from the app against the REAL manager, apply, and report what was saved.
// usage: node ui-exclude.js <OS label text> <rule,rule,...> <reason>
const { chromium } = require('/opt/node-tools/node_modules/playwright'); const fs = require('fs');
const [u, p] = fs.readFileSync('/tmp/claude-0/s/341792579304/scratchpad/idx5/cred.txt', 'utf8').trim().split('\n');
const [osText, rulesArg, reason] = process.argv.slice(2); const rules = rulesArg.split(',');
(async () => {
  const b = await chromium.launch({ args: ['--no-sandbox', '--no-proxy-server'] });
  const pg = await (await b.newContext({ viewport: { width: 1400, height: 1000 } })).newPage(); pg.setDefaultTimeout(30000);
  await pg.goto('http://127.0.0.1:5601/app/login', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(4000);
  await pg.fill('input[data-test-subj="user-name"]', u); await pg.fill('input[data-test-subj="password"]', p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000);
  await pg.goto('http://127.0.0.1:5601/app/wazuh-custom-tabs', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(20000);
  await pg.getByRole('tab', { name: 'CIS-CAT management', exact: true }).first().click(); await pg.waitForTimeout(2000);
  await pg.getByRole('tab', { name: 'Exclusions', exact: true }).first().click(); await pg.waitForTimeout(2500);
  const os = pg.locator('[data-test-subj="ciscat-os"]'); const opts = await os.locator('option').allInnerTexts(); const o = opts.find(t => t.includes(osText));
  if (!o) { console.log('OS not found', opts); process.exit(2); }
  await os.selectOption({ label: o }); await pg.waitForTimeout(2500);
  const rowsLoc = pg.locator('[data-test-subj="ciscat-rules"] tbody tr'); const texts = (await rowsLoc.allInnerTexts()).map(t => t.replace(/\s+/g, ' ').trim());
  console.log('first rows:', texts.slice(0, 3).join(' || ').slice(0, 160), '| total', texts.length);
  for (const r of rules) { const i = texts.findIndex(t => t.split(' ')[0] === r); if (i < 0) { console.log('rule row not found', r); continue; } await rowsLoc.nth(i).locator('input[type=checkbox], label').first().click({ force: true }); }
  const btn = pg.getByRole('button', { name: /Exclude selected/ }); console.log('button:', (await btn.innerText()).trim());
  await btn.click(); await pg.waitForTimeout(1000);
  await pg.locator('[data-test-subj="ciscat-reason"]').fill(reason); await pg.locator('[data-test-subj="ciscat-add-exclusion"]').click(); await pg.waitForTimeout(1000);
  await pg.locator('[data-test-subj="ciscat-save-apply"]').click(); await pg.waitForTimeout(3000);
  if (await pg.locator('.euiModal').count()) await pg.locator('.euiModal button', { hasText: /Apply|Confirm|Save/ }).last().click().catch(() => {});
  await pg.waitForTimeout(3000); console.log('toasts:', (await pg.locator('.euiToast').allInnerTexts()).join(' | ').replace(/\s+/g, ' ').slice(0, 200));
  await b.close();
})();
