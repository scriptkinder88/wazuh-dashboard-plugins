// Writes the CIS-CAT lists the manager would have: operating systems, benchmark sheets, scheduler
// status and the daily coverage history. Times are relative to now, so the scheduler is "alive".
// usage: node fixtures.js <app plugin dir with common/encoded-list.js> <output dir>
const fs = require('fs');
const path = require('path');
const { renderList } = require(path.join(process.argv[2], 'common/encoded-list.js'));
const out = process.argv[3];
fs.mkdirSync(out, { recursive: true });
const pad = n => String(n).padStart(2, '0');
const local = d => `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
const now = new Date();
const ago = ms => new Date(now.getTime() - ms);

const sheet = (benchmark, version, rules) => ({
  _meta: { v: 1, benchmark, version, profiles: ['L1_Server', 'L2_Server'] },
  ...Object.fromEntries(
    rules.map(([rule, title, level, manual]) => [rule, { t: title, p: level === 'L1' ? ['L1_Server', 'L2_Server'] : ['L2_Server'], m: !!manual }]),
  ),
});

const rhel = [
  ['1.1.1.1', 'Ensure mounting of cramfs filesystems is disabled', 'L1'],
  ['1.1.1.2', 'Ensure mounting of squashfs filesystems is disabled', 'L2'],
  ['1.1.2', 'Ensure /tmp is configured', 'L1'],
  ['1.1.10', 'Ensure separate partition exists for /var/tmp', 'L2'],
  ['1.2.1', 'Ensure GPG keys are configured', 'L1', true],
  ['1.3.1', 'Ensure AIDE is installed', 'L1'],
  ['2.1.1', 'Ensure time synchronization is in use', 'L1'],
  ['3.1.1', 'Ensure IP forwarding is disabled', 'L1'],
  ['4.2.1', 'Ensure auditd is installed', 'L2'],
  ['5.2.1', 'Ensure permissions on /etc/ssh/sshd_config are configured', 'L1'],
  ['5.2.2', 'Ensure SSH access is limited', 'L1'],
  ['5.2.10', 'Ensure SSH root login is disabled', 'L1'],
  ['5.4.1', 'Ensure password creation requirements are configured', 'L1'],
  ['6.1.1', 'Audit system file permissions', 'L2', true],
];
const ubuntu = [
  ['1.1.1', 'Ensure mounting of cramfs filesystems is disabled', 'L1'],
  ['2.1', 'Ensure xinetd is not installed', 'L1'],
  ['5.2.8', 'Ensure SSH root login is disabled', 'L1'],
];

const files = {
  'ciscat-oskeys': {
    rhel7: { v: 1, available: true, title: 'Red Hat Enterprise Linux 7', version: '3.1.2', group: 'os-rhel7', policy_id: 'ciscat_rhel9', levels: ['L1', 'L2'], role: 'Server' },
    ubuntu22: { v: 1, available: true, title: 'Ubuntu Linux 22.04 LTS', version: '2.0.0', group: 'os-ubuntu22', levels: ['L1'], role: 'Server' },
  },
  'ciscat-bench-rhel7': sheet('CIS Red Hat Enterprise Linux 7 Benchmark', '3.1.2', rhel),
  'ciscat-bench-ubuntu22': sheet('CIS Ubuntu Linux 22.04 LTS Benchmark', '2.0.0', ubuntu),
  'ciscat-status': {
    scheduler: { last_tick: local(ago(2 * 60 * 1000)), utc_offset: '+0000', version: '2.3.1' },
    'job-j1': { label: 'Monthly RHEL 7', state: 'done', last_run: local(ago(26 * 3600 * 1000)), finished_at: local(ago(25.5 * 3600 * 1000)), sent: 6, failed: 0, skipped: [] },
    'job-r1798000000aa': { label: 'Run now', state: 'done', last_run: local(ago(3 * 3600 * 1000)), finished_at: local(ago(2.9 * 3600 * 1000)), sent: 3, failed: 1, skipped: ['004'] },
    requests: { processed: [] },
  },
  'ciscat-history': Object.fromEntries(
    Array.from({ length: 40 }, (_, i) => {
      const d = ago((39 - i) * 24 * 3600 * 1000).toISOString().slice(0, 10);
      const assessed = Math.min(6, Math.floor(i / 6));
      return [d, { os: { rhel7: { expected: 6, assessed, disconnected: i > 30 ? 1 : 0 } } }];
    }),
  ),
};
for (const [name, records] of Object.entries(files)) fs.writeFileSync(path.join(out, name), renderList(records));
console.log('wrote', Object.keys(files).join(', '));
