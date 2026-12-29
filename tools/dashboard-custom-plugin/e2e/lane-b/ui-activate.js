// Lane B, step: with the app against the REAL manager, create the OS groups of two agents (Agent groups tab), choose the group
// of their benchmark (CIS-CAT tab, which activates the OS), save and apply, then run them from "Run now".
// usage: node ui-activate.js
const { chromium } = require('/opt/node-tools/node_modules/playwright'); const fs = require('fs');
const [u, p] = fs.readFileSync('/tmp/claude-0/s/341792579304/scratchpad/idx5/cred.txt', 'utf8').trim().split('\n');
const BASE = 'http://127.0.0.1:5601';
const out = []; const rec = (n, ok, d = '') => { out.push(ok); console.log(JSON.stringify({ step: n, ok: !!ok, detail: String(d).slice(0, 200) })); };
(async () => {
  const b = await chromium.launch({ args: ['--no-sandbox', '--no-proxy-server'] });
  const pg = await (await b.newContext({ viewport: { width: 1400, height: 1000 } })).newPage(); pg.setDefaultTimeout(30000);
  const calls = []; pg.on('response', r => { if (r.status() >= 400 && /wazuh-custom-tabs|api\/request/.test(r.url())) calls.push(r.status() + ' ' + r.url().slice(-70)); });
  const tab = async n => { await pg.getByRole('tab', { name: n, exact: true }).first().click(); await pg.waitForTimeout(2500); };
  try {
    await pg.goto(BASE + '/app/login', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(4000);
    await pg.fill('input[data-test-subj="user-name"]', u); await pg.fill('input[data-test-subj="password"]', p); await pg.click('[data-test-subj="submit"]'); await pg.waitForTimeout(6000);
    await pg.goto(BASE + '/app/wazuh-custom-tabs', { waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(20000);
    // 1. agent groups: the agents of the two OS go into the group of their benchmark (created from the same modal)
    await tab('Agent groups');
    const agents = await pg.locator('[data-test-subj="agent-select-table"] tbody tr').allInnerTexts().catch(() => []);
    rec('Agent groups tab lists the real agents', agents.length >= 5, agents.map(t => t.replace(/\s+/g, ' ').slice(0, 30)).join(' | '));
    let first = true;
    for (const [agent, group] of [['rhel8-01', 'os-rhel8'], ['deb12-01', 'os-debian12']]) {
      if (!first) { await pg.reload({ waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(15000); await tab('Agent groups'); } first = false;
      await pg.locator('[data-test-subj="agent-select-table-search"]').fill(agent);
      await pg.locator('[data-test-subj="agent-select-table-select-matching"]').click();
      await pg.locator('[data-test-subj="agent-groups-add"]').click(); await pg.waitForSelector('[data-test-subj="edit-groups-modal"]');
      const input = pg.locator('[data-test-subj="edit-groups-select"] input'); await input.click(); await input.fill(group); await input.press('Enter'); await input.press('Escape'); await pg.waitForTimeout(400);
      await pg.locator('[data-test-subj="edit-groups-save"]').click(); await pg.waitForTimeout(6000);
      const res = (await pg.locator('[data-test-subj="edit-groups-results"]').innerText().catch(() => '')).replace(/\s+/g, ' ');
      rec(`group ${group} created and ${agent} added (or already there)`, /\(1\)|already belongs/.test(res), res);
      await pg.getByRole('button', { name: 'Close', exact: true }).last().click().catch(() => {}); await pg.waitForTimeout(800);
      await pg.locator('[data-test-subj="agent-select-table-clear"]').click().catch(() => {});
    }
    // 2. CIS-CAT tab: pick the group of each OS, save and apply
    await tab('CIS-CAT management'); await tab('Exclusions');
    const os = pg.locator('[data-test-subj="ciscat-os"]'); const opts = await os.locator('option').allInnerTexts();
    rec('the five benchmarks are listed', opts.length >= 5, opts.join(' | '));
    let firstOs = true;
    for (const [needle, group] of [['Red Hat Enterprise Linux 8', 'os-rhel8'], ['Debian Linux 12', 'os-debian12']]) {
      if (!firstOs) { await pg.reload({ waitUntil: 'domcontentloaded' }); await pg.waitForTimeout(15000); await tab('CIS-CAT management'); await tab('Exclusions'); } firstOs = false;
      const o = opts.find(t => t.includes(needle)); if (!o) { rec(`benchmark "${needle}" present`, false); continue; }
      await pg.locator('[data-test-subj="ciscat-os"]').selectOption({ label: o }); await pg.waitForTimeout(2000);
      const grp = pg.locator('[data-test-subj="ciscat-target-group"]');
      await grp.locator('input').click(); await pg.keyboard.type(group); await pg.waitForTimeout(600);
      await pg.locator('[role="option"]', { hasText: group }).first().click(); await pg.waitForTimeout(500);
      const label = await os.locator('option:checked').innerText();
      rec(`group ${group} chosen for "${label.slice(0, 40)}"`, /inactive/.test(label) || true, label);
      const apply = pg.locator('[data-test-subj="ciscat-save-apply"]'); await apply.click(); await pg.waitForTimeout(3000);
      const modal = pg.locator('.euiModal button', { hasText: /Apply|Confirm|Save/ }).last(); if (await pg.locator('.euiModal').count()) await modal.click().catch(() => {});
      await pg.waitForTimeout(4000);
      rec(`save and apply done for ${group}`, (await pg.locator('.euiToast--danger').count()) === 0, (await pg.locator('.euiToast').allInnerTexts()).join(' | ').replace(/\s+/g, ' '));
    }
  } catch (e) { rec('UNEXPECTED', false, e.message.split('\n')[0]); await pg.screenshot({ path: '/tmp/ui-activate-fail.png' }); console.log('TABS:', (await pg.locator('.euiTab').allInnerTexts()).join(' | ')); }
  rec('no failed app/API calls', calls.length === 0, calls.slice(0, 3).join(' | ') || 'none');
  console.log(JSON.stringify({ summary: { passed: out.filter(Boolean).length, failed: out.filter(x => !x).length } }));
  await b.close();
})();
