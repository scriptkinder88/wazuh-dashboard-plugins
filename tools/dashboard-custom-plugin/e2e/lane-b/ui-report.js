// Lane B: download the CIS-CAT report PDF of the five real agents from the app (alerts of the real manager in the indexer).
// usage: node ui-report.js <outfile.pdf> [ciscat|all]
const { chromium } = require('/opt/node-tools/node_modules/playwright'); const fs = require('fs');
const [u, p] = fs.readFileSync('/tmp/claude-0/s/341792579304/scratchpad/idx5/cred.txt', 'utf8').trim().split('\n');
const [outfile, kind] = [process.argv[2], process.argv[3] || 'ciscat'];
(async () => {
  const b = await chromium.launch({ args: ['--no-sandbox', '--no-proxy-server'] });
  const ctx = await b.newContext({ viewport: { width: 1400, height: 1000 }, acceptDownloads: true }); const pg = await ctx.newPage(); pg.setDefaultTimeout(60000);
  await pg.goto('http://127.0.0.1:5601/app/login', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(4000);
  await pg.fill('input[data-test-subj="user-name"]', u); await pg.fill('input[data-test-subj="password"]', p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000);
  await pg.goto('http://127.0.0.1:5601/app/wazuh-custom-tabs', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(20000);
  await pg.getByRole('tab', { name: 'SCA report (PDF)', exact: true }).first().click(); await pg.waitForTimeout(3000);
  for (const n of ['rhel7-01', 'rhel8-01', 'rhel9-01', 'deb11-01', 'deb12-01']) { await pg.locator('[data-test-subj="sca-report-agents-search"]').fill(n); await pg.locator('[data-test-subj="sca-report-agents-select-matching"]').click(); }
  console.log('selected:', (await pg.locator('[data-test-subj="sca-report-agents-count"]').innerText()).trim());
  if (kind === 'ciscat') await pg.locator('label[for="sca-report-ciscat"]').click();
  const [dl] = await Promise.all([pg.waitForEvent('download', { timeout: 120000 }), pg.locator('[data-test-subj="sca-report-generate"]').click()]);
  fs.copyFileSync(await dl.path(), outfile); console.log('saved', dl.suggestedFilename(), fs.statSync(outfile).size, 'bytes');
  await b.close();
})();
