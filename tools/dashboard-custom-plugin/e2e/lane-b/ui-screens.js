// Lane B: open the app screens against a REAL manager and dump what they show (screenshots + JSON).
// usage: node ui-screens.js <outdir> <tag> <agent name part>
const { chromium } = require('/opt/node-tools/node_modules/playwright'); const fs = require('fs');
const [u, p] = fs.readFileSync('/tmp/claude-0/s/341792579304/scratchpad/idx5/cred.txt', 'utf8').trim().split('\n');
const [out, tag, agent] = process.argv.slice(2); fs.mkdirSync(out, { recursive: true });
(async () => {
  const b = await chromium.launch({ args: ['--no-sandbox', '--no-proxy-server'] });
  const pg = await (await b.newContext({ viewport: { width: 1400, height: 1000 } })).newPage(); pg.setDefaultTimeout(30000);
  let cur = 'load'; const errors = []; pg.on('pageerror', e => errors.push(cur + ': ' + String(e).slice(0, 140))); pg.on('response', r => { if (r.status() >= 400) errors.push(cur + ': HTTP ' + r.status() + ' ' + r.url().replace(/^https?:\/\/[^/]+/, '').slice(0, 90)); });
  const res = { tag, errors };
  const shot = n => pg.screenshot({ path: `${out}/${tag}-${n}.png`, fullPage: true });
  await pg.goto('http://127.0.0.1:5601/app/login', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(4000);
  await pg.fill('input[data-test-subj="user-name"]', u); await pg.fill('input[data-test-subj="password"]', p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000);
  await pg.goto('http://127.0.0.1:5601/app/wazuh-custom-tabs', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(20000);
  res.tabs = await pg.locator('.euiTab').allInnerTexts();
  // SCA checks
  cur = 'sca-checks';
  await pg.getByRole('tab', { name: 'SCA checks', exact: true }).first().click(); await pg.waitForTimeout(2500);
  await pg.locator('[data-test-subj="sca-agent-select"] input').click(); await pg.keyboard.type(agent); await pg.waitForTimeout(1200);
  const opts = await pg.locator('[role="option"]').allInnerTexts(); res.agentOptions = opts.slice(0, 5);
  await pg.locator('[role="option"]').first().click(); await pg.waitForTimeout(5000);
  const pol = pg.locator('[data-test-subj="sca-policy-select"]');
  res.policies = (await pol.count()) ? await pol.locator('option').allInnerTexts() : [];
  const rows = await pg.locator('[data-test-subj="sca-checks-table"] tbody tr').allInnerTexts();
  res.scaRows = rows.length; res.scaFirst = rows.slice(0, 2).map(t => t.replace(/\s+/g, ' ').slice(0, 120));
  res.scaPager = (await pg.locator('.euiPagination, [data-test-subj="sca-checks-table"] ~ *').first().innerText().catch(() => '')).replace(/\s+/g, ' ').slice(0, 80); res.scaAll = rows.map(t => t.replace(/\s+/g, ' '));
  await shot('sca-checks');
  // CIS-CAT management
  cur = 'ciscat-exclusions';
  await pg.getByRole('tab', { name: 'CIS-CAT management', exact: true }).first().click(); await pg.waitForTimeout(3000);
  await shot('ciscat-exclusions-tab');
  const os = pg.locator('[data-test-subj="ciscat-os"]'); res.osOptions = (await os.locator('option').allInnerTexts()).slice(0, 12);
  const o = res.osOptions.find(t => /rhel9|Red Hat Enterprise Linux 9/i.test(t));
  if (o) { await os.selectOption({ label: o }); await pg.waitForTimeout(3000); res.rulesRows = await pg.locator('[data-test-subj="ciscat-rules"] tbody tr').count(); res.osSelected = o; await shot('ciscat-exclusions-rules'); }
  cur = 'ciscat-schedule'; await pg.locator('[data-test-subj="ciscat-tab-schedule"]').click(); await pg.waitForTimeout(2500); res.scheduleText = (await pg.locator('[data-test-subj="ciscat-schedules"]').innerText()).replace(/\s+/g, ' ').slice(0, 300); await shot('ciscat-schedule');
  cur = 'ciscat-status'; await pg.locator('[data-test-subj="ciscat-tab-status"]').click(); await pg.waitForTimeout(3000); res.statusText = (await pg.locator('.euiPageBody, main, body').first().innerText()).replace(/\s+/g, ' ').slice(-900); await shot('ciscat-status');
  cur = 'agent-groups'; await pg.getByRole('tab', { name: 'Agent groups', exact: true }).first().click(); await pg.waitForTimeout(3500); res.groupsText = (await pg.locator('body').innerText()).replace(/\s+/g, ' ').slice(-500); await shot('agent-groups');
  cur = 'fim-rules'; await pg.getByRole('tab', { name: 'FIM rules', exact: true }).first().click(); await pg.waitForTimeout(3500); await shot('fim-rules');
  console.log(JSON.stringify(res)); await b.close();
})();
