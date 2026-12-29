// Scale test driver. usage (inside the dashboard container's network namespace):
//   node run-scale.js <agents> <out dir> <password file> [scenarios: A,B,C,D,E]
// Resets the stand-in API to <agents> agents, then times each user action of the app, counts the Wazuh API calls
// it caused, the longest freeze of the page (event loop) and the browser heap.
const { chromium } = require('/opt/node-tools/node_modules/playwright');
const fs = require('fs'); const { execSync } = require('child_process');
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const [N, OUT, PWF, ONLY] = [+process.argv[2], process.argv[3], process.argv[4], (process.argv[5] || 'A,B,C,D,E').split(',')];
const PW = fs.readFileSync(PWF, 'utf8').trim(); const API = 'https://127.0.0.1:55000'; const BASE = 'http://127.0.0.1:5601';
fs.mkdirSync(OUT, { recursive: true });
const get = async p => (await fetch(API + p)).json();
const results = []; let page, cdp;
const norm = p => p.split('?')[0].replace(/\/groups\/[^/]+/, '/groups/G').replace(/\/(\d{3,4})(?=\/|$)/g, '/ID').replace(/\/lists\/files\/[^/]+/, '/lists/files/NAME');
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function step(scn, name, budgetMs, fn) {
  const since = Date.now(); await page.evaluate(() => { window.__stalls = []; }).catch(() => {});
  let note = '', ok = true, t0 = Date.now();
  try { note = (await fn()) || ''; } catch (e) { ok = false; note = 'ERROR ' + String(e.message).split('\n')[0].slice(0, 160); }
  const ms = Date.now() - t0;
  const stalls = await page.evaluate(() => window.__stalls || []).catch(() => []);
  const log = await get('/__log?since=' + since).catch(() => []);
  const by = {}; log.filter(r => !String(r[2]).startsWith('/security/user/authenticate')).forEach(r => { const k = r[1] + ' ' + norm(r[2]); by[k] = (by[k] || 0) + 1; });
  const calls = Object.values(by).reduce((a, b) => a + b, 0);
  const heap = await cdp.send('Performance.getMetrics').then(m => Math.round(m.metrics.find(x => x.name === 'JSHeapUsedSize').value / 1048576)).catch(() => -1);
  const maxStall = stalls.length ? Math.max(...stalls) : 0;
  const verdict = ok && ms <= budgetMs && maxStall < 3000 ? 'PASS' : 'FAIL';
  if (verdict === 'FAIL' || ms > budgetMs / 2) await page.screenshot({ path: `${OUT}/${scn}-${name.replace(/[^a-z0-9]+/gi, '_')}.png` }).catch(() => {});
  const top = Object.entries(by).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k, v]) => `${v}x ${k}`).join('; ');
  results.push({ scn, name, ms, budgetMs, calls, maxStall, heapMB: heap, verdict, note, top });
  console.log(`${verdict} ${scn} | ${name} | ${ms} ms | calls ${calls} | stall ${maxStall} ms | heap ${heap} MB | ${note}${top ? ' | ' + top : ''}`);
}
const quiet = async (quietMs = 2000, max = 120000) => { const t = Date.now(); let last = -1, since = Date.now(); while (Date.now() - t < max) { const n = (await get('/__log?since=0')).length; if (n !== last) { last = n; since = Date.now(); } else if (Date.now() - since >= quietMs) return Date.now() - since; await sleep(250); } return -1; };
const members = async g => ((await get('/groups?limit=500&search=' + g)).data.affected_items.find(x => x.name === g) || {}).count;
const tab = name => page.getByRole('tab', { name, exact: true }).first().click();
const rowsStable = async (sel, ms = 25000) => {
  const t = Date.now(); let last = -1, same = 0;
  while (Date.now() - t < ms) { const c = await page.locator(sel).count(); if (c > 0 && c === last) { if (++same >= 2) return c; } else same = 0; last = c; await sleep(250); }
  throw new Error('rows did not settle for ' + sel);
};
(async () => {
  const fleet = (await get(`/agents?limit=100000&select=id,name,status`)).data.affected_items; // before the reset: the previous fleet
  const rs = await get(`/__reset?n=${N}${process.env.RATE ? "&rate=1" : ""}`); console.log('stand-in reset:', JSON.stringify(rs));
  for (const [g, c] of [['scale-100', 100], ['scale-300', 300], ['scale-500', 500]]) await get(`/__mkgroup?name=${g}&start=1&count=${Math.min(c, N)}`);
  const agents = (await get(`/agents?limit=100000&select=id,name,status`)).data.affected_items;
  const never = agents.find(a => a.status === 'never_connected'); const probe = agents.find(a => a.id === '002');
  const browser = await chromium.launch({ args: ['--no-sandbox', '--no-proxy-server'] });
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 }, acceptDownloads: true }); page = await ctx.newPage(); page.setDefaultTimeout(60000);
  const errors = []; page.on('console', m => { if (m.type() === 'error') errors.push(m.text().slice(0, 140)); }); page.on('pageerror', e => errors.push('PAGEERROR ' + String(e.message).slice(0, 140)));
  await page.addInitScript(() => { window.__stalls = []; let last = performance.now(); setInterval(() => { const n = performance.now(); if (n - last > 1500) window.__stalls.push(Math.round(n - last)); last = n; }, 250); });
  cdp = await ctx.newCDPSession(page); await cdp.send('Performance.enable');
  await page.goto(BASE + '/app/login', { waitUntil: 'domcontentloaded' }); await page.waitForSelector('input[data-test-subj="user-name"]');
  await page.fill('input[data-test-subj="user-name"]', 'admin'); await page.fill('input[data-test-subj="password"]', PW); await page.click('[data-test-subj="submit"]'); await page.waitForTimeout(5000);
  await step('0', 'open the app (first load)', 10000, async () => { await page.goto(BASE + '/app/wazuh-custom-tabs', { waitUntil: 'domcontentloaded' }); await page.getByRole('tab', { name: 'CIS-CAT management', exact: true }).first().waitFor(); await page.locator('[data-test-subj="ciscat-rules"]').waitFor(); });

  if (ONLY.includes('A')) {
    await step('A', 'SCA checks: open tab', 10000, async () => { await tab('SCA checks'); await page.locator('[data-test-subj="sca-agent-select"] input').waitFor(); });
    await step('A', 'SCA checks: open the agent list', 3000, async () => { await page.locator('[data-test-subj="sca-agent-select"] input').click(); await page.locator('[role="option"]').first().waitFor(); return 'first option: ' + (await page.locator('[role="option"]').first().innerText()); });
    await step('A', 'SCA checks: type to search', 3000, async () => { await page.keyboard.type('win-01'); await page.waitForFunction(() => { const o = [...document.querySelectorAll('[role="option"]')]; return o.length && o.every(x => x.innerText.includes('win-01')); }); return 'options visible: ' + (await page.locator('[role="option"]').count()); });
    await step('A', 'SCA checks: choose an agent, policies and 100 checks', 10000, async () => {
      await page.locator('[data-test-subj="sca-agent-select"] input').fill(''); await page.keyboard.type(probe.name); await page.locator('[role="option"]').first().click();
      await page.waitForFunction(() => document.querySelectorAll('[data-test-subj="sca-policy-select"] option').length >= 3); const r = await rowsStable('[data-test-subj="sca-checks-table"] tbody tr'); return `policies 3, rows shown ${r}`; });
    await step('A', 'SCA checks: switch policy', 3000, async () => { await page.locator('[data-test-subj="sca-policy-select"]').selectOption({ index: 2 }); await sleep(300); const r = await rowsStable('[data-test-subj="sca-checks-table"] tbody tr'); return 'rows ' + r; });
    if (never) await step('A', 'SCA checks: agent that never connected', 5000, async () => {
      await page.locator('[data-test-subj="sca-agent-select"] input').click(); await page.keyboard.press('Control+A'); await page.keyboard.type(never.name); await page.locator('[role="option"]').first().click();
      await page.getByText('has never connected to the manager').waitFor(); return 'friendly message shown'; });
  }
  if (ONLY.includes('B')) {
    await step('B', 'CIS-CAT: open tab (350 controls)', 10000, async () => { await tab('CIS-CAT management'); await page.locator('[data-test-subj="ciscat-rules"]').waitFor(); await rowsStable('[data-test-subj="ciscat-rules"] tbody tr'); });
    let worst = 0;
    await step('B', 'CIS-CAT: change the OS (8 benchmarks, slowest one counts)', 30000, async () => { for (const k of ['rhel7', 'rhel8', 'rhel9', 'debian11', 'debian12', 'ol8', 'win2019', 'win2022']) { const t = Date.now(); await page.locator('[data-test-subj="ciscat-os"]').selectOption(k); await sleep(200); await rowsStable('[data-test-subj="ciscat-rules"] tbody tr'); worst = Math.max(worst, Date.now() - t - 700); } if (worst > 3000) throw new Error('slowest change ' + worst + ' ms'); return 'slowest change about ' + worst + ' ms'; });
    await step('B', 'CIS-CAT: group list and choose the 300-server group', 3000, async () => {
      await page.locator('[data-test-subj="ciscat-target-group"] input').click(); await page.locator('[role="option"]').first().waitFor(); await page.keyboard.type('app-big'); await page.locator('[role="option"]', { hasText: /^app-big$/ }).first().click(); });
    await step('B', 'CIS-CAT: servers of the group', 5000, async () => {
      const acc = page.locator('[data-test-subj="ciscat-group-agents"] button').first(); await page.getByText(/Servers in this group \(\d+\)/).waitFor(); const title = await acc.innerText(); await acc.click(); await page.locator('[data-test-subj="ciscat-group-agents-list"]').waitFor();
      const m = await page.evaluate(() => { const e = document.querySelector('[data-test-subj="ciscat-group-agents-list"]'); return [e.clientHeight, e.scrollHeight, e.querySelectorAll('tbody tr').length]; }); return `${title.trim()}; box ${m[0]} px of ${m[1]} px, ${m[2]} rows in the DOM`; });
    await step('B', 'CIS-CAT: exclude 5 controls, save and apply', 8000, async () => {
      await page.locator('[data-test-subj="ciscat-os"]').selectOption('rhel9'); await rowsStable('[data-test-subj="ciscat-rules"] tbody tr');
      const rows = page.locator('[data-test-subj="ciscat-rules"] tbody tr'); const texts = (await rows.allInnerTexts()).map(t => t.replace(/\s+/g, ' ').trim());
      for (const c of ['1.1.2', '1.1.3', '1.1.5', '1.1.6', '1.1.8']) { const i = texts.findIndex(t => t.split(' ')[0] === c); if (i < 0) throw new Error('row not found ' + c); await rows.nth(i).locator('input[type=checkbox], label').first().click({ force: true }); }
      await page.getByRole('button', { name: /Exclude selected/ }).click(); await page.locator('[data-test-subj="ciscat-reason"]').fill('scale test'); await page.locator('[data-test-subj="ciscat-add-exclusion"]').click();
      await page.locator('[data-test-subj="ciscat-save-apply"]').click(); await sleep(500); if (await page.locator('.euiModal').count()) await page.locator('.euiModal button', { hasText: /Apply|Confirm|Save/ }).last().click().catch(() => {});
      await page.locator('.euiToast').first().waitFor(); return (await page.locator('.euiToast').first().innerText()).replace(/\s+/g, ' ').slice(0, 80); });
    await step('B', 'CIS-CAT: coverage chart, 1 year of 400 days', 3000, async () => { await page.getByText('1 year', { exact: true }).first().click(); await sleep(500); });
    await step('B', 'Schedule: open tab', 5000, async () => { await page.locator('[data-test-subj="ciscat-tab-schedule"]').click(); await page.locator('[data-test-subj="ciscat-schedules"]').waitFor(); });
    await step('B', 'Run now: open flyout and the agents list (all agents)', 5000, async () => {
      await page.locator('[data-test-subj="ciscat-run-now"]').click(); await page.locator('.euiFlyout').waitFor(); await page.locator('.euiFlyout label', { hasText: /^Agents$/ }).click();
      await page.locator('[data-test-subj="ciscat-run-agents"] input').click(); await page.locator('[role="option"]').first().waitFor(); return 'agent options open'; });
    await step('B', 'Run now: filter the agents and pick 3', 3000, async () => { await page.keyboard.type('win-01'); await sleep(300); for (let i = 0; i < 3; i++) { await page.locator('[role="option"]').first().click(); await sleep(200); } });
    await step('B', 'Run now: groups list', 3000, async () => { await page.locator('.euiFlyout label', { hasText: /^Agent groups$/ }).click(); await page.locator('[data-test-subj="ciscat-run-groups"] input').click(); await page.locator('[role="option"]').first().waitFor(); await page.keyboard.press('Escape'); await page.locator('.euiFlyout button', { hasText: 'Cancel' }).click().catch(() => {}); });
    await step('B', 'Status: 200 runs and the 15-day strip', 5000, async () => { await page.locator('[data-test-subj="ciscat-tab-status"]').click(); await page.locator('[data-test-subj="ciscat-runs-timeline"]').waitFor(); const c = await page.locator('[data-test-subj="ciscat-day-2026-12-29"]').count(); const r = await page.locator('table tbody tr').count(); return `strip ${c ? 'ok' : 'missing'}, ${r} table rows`; });
  }
  if (ONLY.includes('C')) {
    await step('C', 'Agent groups: open the tab', 10000, async () => { await tab('Agent groups'); await page.waitForFunction(() => /of [1-9]\d*/.test((document.querySelector('[data-test-subj="agent-select-table-count"]') || {}).innerText || ''), null, { timeout: 60000 }); return (await page.locator('[data-test-subj="agent-select-table-count"]').innerText()).replace(/\s+/g, ' '); });
    await step('C', 'Agent groups: filter the list', 3000, async () => { await page.locator('[data-test-subj="agent-select-table-search"]').fill('rhel-01'); await sleep(400); return (await page.locator('[data-test-subj="agent-select-table-count"]').innerText()).replace(/\s+/g, ' '); });
    let chosen = 0;
    await step('C', 'Agent groups: select the matching agents', 3000, async () => { await page.locator('[data-test-subj="agent-select-table-select-matching"]').click(); await sleep(300); const t = await page.locator('[data-test-subj="agent-select-table-count"]').innerText(); chosen = +(/(\d+) selected/.exec(t) || [0, 0])[1]; return t.replace(/\s+/g, ' '); });
    await step('C', 'Agent groups: add them to a group', 10000, async () => {
      await page.locator('[data-test-subj="agent-groups-add"]').click(); await page.locator('[data-test-subj="edit-groups-modal"]').waitFor(); await page.locator('[data-test-subj="edit-groups-select"] input').click(); await page.keyboard.type('app-040'); await page.locator('[role="option"]', { hasText: /^app-040$/ }).first().click(); await page.locator('[data-test-subj="edit-groups-modal"] >> text=Selected agents').first().click();
      await page.locator('[data-test-subj="edit-groups-save"]').click(); await page.locator('[data-test-subj="edit-groups-results"]').waitFor(); await page.locator('[data-test-subj="edit-groups-ok-app-040"], [data-test-subj="edit-groups-failed-app-040"]').first().waitFor({ timeout: 30000 }).catch(() => {}); return `group app-040 now has ${await members('app-040')} servers (${chosen} sent)`; });
    await page.locator('[data-test-subj="edit-groups-close"]').click().catch(() => {}); await page.keyboard.press('Escape').catch(() => {});
    await step('C', 'Agent groups: remove them again', 10000, async () => {
      await page.locator('[data-test-subj="agent-groups-remove"]').click(); await page.locator('[data-test-subj="edit-groups-modal"]').waitFor(); await page.locator('[data-test-subj="edit-groups-select"] input').click(); await page.keyboard.type('app-040'); await page.locator('[role="option"]', { hasText: /^app-040$/ }).first().click(); await page.locator('[data-test-subj="edit-groups-modal"] >> text=Selected agents').first().click();
      await page.locator('[data-test-subj="edit-groups-save"]').click(); await page.locator('[data-test-subj="edit-groups-ok-app-040"], [data-test-subj="edit-groups-failed-app-040"]').first().waitFor({ timeout: 30000 }).catch(() => {}); return `group app-040 now has ${await members('app-040')} servers`; });
    await page.locator('[data-test-subj="edit-groups-close"]').click().catch(() => {});
  }
  if (ONLY.includes('D')) {
    await step('D', 'FIM rules: open tab (all groups read)', 10000, async () => { await tab('FIM rules'); await page.locator('[data-test-subj="fim-management"]').waitFor(); await sleep(500); const q = await quiet(2000); return 'the API calls stopped ' + q + ' ms after the last one'; });
    await step('D', 'FIM rules: leave and come back (cached?)', 10000, async () => { await tab('SCA checks'); await sleep(300); await tab('FIM rules'); await page.locator('[data-test-subj="fim-management"]').waitFor(); await sleep(500); await quiet(2000); });
    await step('D', 'FIM rules: agents panel', 5000, async () => { await page.locator('[data-test-subj="fim-tab-agents"]').click(); await page.locator('[data-test-subj="fim-agents-table"]').waitFor(); return (await page.locator('[data-test-subj="fim-agents-table"] tbody tr').count()) + ' rows in the page'; });
  }
  if (ONLY.includes('E')) {
    await step('E', 'PDF report: open tab', 10000, async () => { await tab('SCA report (PDF)'); await page.locator('[data-test-subj="sca-report-agents-count"]').waitFor(); return (await page.locator('[data-test-subj="sca-report-agents-count"]').innerText()).replace(/\s+/g, ' '); });
    const sampler = () => { let peak = 0, stop = false; const loop = (async () => { while (!stop) { try { const o = execSync(`docker exec scale-svc sh -c "ps -eo rss,args | grep 'wazuh-dashboard/src/cli' | grep -v grep | head -1"`, { timeout: 4000 }).toString().trim().split(/\s+/)[0]; peak = Math.max(peak, Math.round(+o / 1024)); } catch (e) {} await sleep(700); } })(); return async () => { stop = true; await loop; return peak; }; };
    const gen = async (label, group, ciscat, expect) => step('E', `PDF: ${label}`, 180000, async () => {
      await page.locator('[data-test-subj="sca-report-agents-clear"]').click().catch(() => {}); await sleep(300);
      await page.locator('[data-test-subj="sca-report-groups"] [data-test-subj="comboBoxClearButton"]').click().catch(() => {}); await sleep(200); await page.locator('[data-test-subj="sca-report-groups"] input').click(); await page.keyboard.type(group); await page.locator('[role="option"]', { hasText: new RegExp('^' + group + '$') }).first().click(); await page.keyboard.press('Escape');
      await page.locator('[data-test-subj="sca-report-add-groups"]').click(); await sleep(500); const selected = (await page.locator('[data-test-subj="sca-report-agents-count"]').innerText()).replace(/\s+/g, ' ');
      const box = page.locator('label[for="sca-report-ciscat"]'); const checked = await page.locator('#sca-report-ciscat').isChecked().catch(() => false); if (checked !== ciscat) await box.click();
      if (expect === 0) { const dis = await page.locator('[data-test-subj="sca-report-generate"]').isDisabled(); const msg = (await page.locator('text=/At most \\d+ servers per report/').first().innerText().catch(() => 'no message')); return `${selected}; Generate button ${dis ? 'DISABLED' : 'ENABLED'}; message: "${msg}"; no request sent`; }
      const stop = sampler(); const t0 = Date.now();
      const dl = page.waitForEvent('download', { timeout: 170000 }).catch(() => null); await page.locator('[data-test-subj="sca-report-generate"]').click();
      const d = await Promise.race([dl, page.locator('.euiCallOut--danger').first().waitFor({ timeout: 170000 }).then(() => null)]); const peak = await stop();
      if (!d) { const msg = (await page.locator('.euiCallOut--danger').first().innerText().catch(() => 'no message')).replace(/\s+/g, ' ').slice(0, 160); return `${selected}; NO PDF, message: "${msg}"; dashboard RSS peak ${peak} MB`; }
      const file = `${OUT}/report-${label.replace(/[^a-z0-9]+/gi, '_')}.pdf`; fs.copyFileSync(await d.path(), file); const size = fs.statSync(file).size;
      let txt = ''; try { txt = execSync(`pdftotext -layout ${file} -`, { maxBuffer: 1 << 28 }).toString(); } catch (e) {}
      const rows = (txt.match(/^\s*\d{3,4}\s+\S+\s+(\d+%|-)\s+\d+/gm) || []).length;
      return `${selected}; PDF ${Math.round(size / 1024)} KB in ${Math.round((Date.now() - t0) / 1000)} s, ${rows} server rows in the text (expected ${expect}); dashboard RSS peak ${peak} MB`; });
    await gen('100 servers, all policies', 'scale-100', false, Math.min(100, N));
    await gen('300 servers, all policies', 'scale-300', false, Math.min(300, N));
    await gen('500 servers, all policies', 'scale-500', false, Math.min(500, N));
    await gen('500 servers, CIS-CAT only', 'scale-500', true, Math.min(500, N));
    await gen('300 servers, CIS-CAT only', 'app-big', true, 300);
    await gen('more than 500 (the default group)', 'default', false, 0);
  }
  const rss = (() => { try { return execSync(`docker exec scale-svc sh -c "ps -eo rss,args | grep 'wazuh-dashboard/src/cli' | grep -v grep | head -1"`).toString().trim().split(/\s+/)[0]; } catch (e) { return '0'; } })();
  fs.writeFileSync(`${OUT}/results.json`, JSON.stringify({ agents: N, dashboardRssMB: Math.round(+rss / 1024), consoleErrors: [...new Set(errors)].slice(0, 15), results }, null, 1));
  console.log('console errors:', [...new Set(errors)].slice(0, 6)); console.log('dashboard RSS at the end:', Math.round(+rss / 1024), 'MB');
  await browser.close();
})().catch(e => { console.log('FATAL', e); process.exit(1); });
