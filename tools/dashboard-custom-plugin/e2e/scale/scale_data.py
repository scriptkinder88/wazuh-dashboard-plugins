"""Deterministic fleet for the scale test: agents, groups, SCA policies and checks, CIS-CAT lists.
Shared by the stand-in API (standin.py) and the alerts seeder (seed_alerts.py)."""
import base64, json, zlib, datetime

# key, family, os name, platform, version, benchmark title, benchmark version, weight (of 100 agents)
OS = [
    ('rhel7', 'rhel', 'Red Hat Enterprise Linux', 'rhel', '7.9', 'CIS Red Hat Enterprise Linux 7', '3.1.2', 8),
    ('rhel8', 'rhel', 'Red Hat Enterprise Linux', 'rhel', '8.10', 'CIS Red Hat Enterprise Linux 8', '3.0.0', 12),
    ('rhel9', 'rhel', 'Red Hat Enterprise Linux', 'rhel', '9.4', 'CIS Red Hat Enterprise Linux 9', '2.0.0', 15),
    ('debian11', 'debian', 'Debian GNU/Linux', 'debian', '11', 'CIS Debian Linux 11', '2.0.0', 8),
    ('debian12', 'debian', 'Debian GNU/Linux', 'debian', '12', 'CIS Debian Linux 12', '1.1.0', 10),
    ('ol8', 'rhel', 'Oracle Linux Server', 'ol', '8.9', 'CIS Oracle Linux 8', '4.0.0', 7),
    ('win2019', 'windows', 'Microsoft Windows Server 2019 Datacenter', 'windows', '10.0.17763', 'CIS Microsoft Windows Server 2019', '3.0.0', 20),
    ('win2022', 'windows', 'Microsoft Windows Server 2022 Standard', 'windows', '10.0.20348', 'CIS Microsoft Windows Server 2022', '2.0.0', 20),
]
PREFIX = {'rhel': 'rhel', 'debian': 'deb', 'windows': 'win'}
_CUM = []
_t = 0
for _o in OS:
    _t += _o[7]
    _CUM.append(_t)


def h(*parts):
    return zlib.crc32(':'.join(str(p) for p in parts).encode())


def os_of(i):
    r = (i - 1) % 100
    for n, c in enumerate(_CUM):
        if r < c:
            return OS[n]
    return OS[-1]


def agent_id(i):
    return '%03d' % i


def status_of(i):
    if i % 50 == 0: return 'disconnected'
    if i % 47 == 0: return 'never_connected'
    if i % 31 == 0: return 'pending'
    return 'active'


def build_fleet(n):
    """agents dict id -> record, groups dict name -> [ids]."""
    agents, groups = {}, {}
    big = 0
    for i in range(1, n + 1):
        o = os_of(i)
        key = o[0]
        gl = ['default', 'os-' + key]
        if h('base', i) % 10 < 4: gl.append('ciscat-%s-base' % key)
        for k in range(h('apps', i) % 3):                      # 0-2 app groups
            gl.append('app-%03d' % (1 + h('app', i, k) % 85))
        if i % 5 == 0 and big < 300:
            gl.append('app-big'); big += 1
        gl = list(dict.fromkeys(gl))
        agents[agent_id(i)] = {
            'id': agent_id(i), 'name': '%s-%04d' % (PREFIX[o[1]], i), 'ip': '10.%d.%d.%d' % (i // 65025 % 250, i // 255 % 255, i % 255 + 1),
            'status': status_of(i), 'group': gl, 'version': 'Wazuh v4.14.7',
            'os': {'name': o[2], 'platform': o[3], 'version': o[4]}, 'osk': key,
        }
        for g in gl: groups.setdefault(g, []).append(agent_id(i))
    for o in OS: groups.setdefault('os-' + o[0], [])
    return agents, groups


def policies_of(agent):
    """[(policy_id, name, n_checks, is_ciscat)] of one agent."""
    i = int(agent['id']); key = agent['osk']; o = [x for x in OS if x[0] == key][0]
    out = []
    if o[1] == 'windows':
        out.append(('cis_%s_enterprise' % key, 'CIS Microsoft Windows Server %s Benchmark' % key[3:], 100, False))
        out.append(('cis_%s_ms' % key, 'CIS Microsoft Windows Server %s Member Server' % key[3:], 60, False))
    else:
        out.append(('cis_%s' % key, 'CIS Benchmark for %s %s' % (o[2], o[4]), 100, False))
        out.append(('sca_distro_independent_linux', 'System audit for Unix based systems', 60, False))
    if i % 2 == 0:                                              # the CIS-CAT bridge assesses half of the fleet
        out.append(('cis_%s_tailored_l1_server' % key, '%s v%s - TAILORED Level_1 Server (os-%s)' % (o[5], o[6], key), 67 + h('n', i) % 34, True))
    return out


def check_cis(k):
    return '%d.%d.%d' % (1 + k // 40, 1 + (k // 8) % 5, 1 + k % 8)


def checks_of(agent, policy_id, n):
    res = []
    for k in range(n):
        r = h(agent['id'], policy_id, k) % 100
        result = 'passed' if r < 68 else ('failed' if r < 94 else 'not applicable')
        res.append({'id': 10000 + k, 'cis': check_cis(k), 'title': 'Ensure %s item %d is configured' % (policy_id.split('_')[1] if '_' in policy_id else 'sys', k + 1),
                    'result': result, 'description': 'Description of control %s.' % check_cis(k), 'rationale': 'Rationale %d' % k,
                    'remediation': 'Run the remediation %d' % k})
    return res


def counts(checks):
    p = sum(1 for c in checks if c['result'] == 'passed'); f = sum(1 for c in checks if c['result'] == 'failed')
    return p, f, len(checks) - p - f


# ---- CIS-CAT lists ----------------------------------------------------------------------------
def encode(obj):
    s = json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    return base64.urlsafe_b64encode(s).decode().rstrip('=')


def render(records):
    return ''.join('%s:%s\n' % (k, encode(records[k])) for k in sorted(records))


def iso_local(d):
    return d.strftime('%Y-%m-%dT%H:%M:%S')


def ciscat_lists(n_agents, n_runs=200, n_days=400, n_rules=350):
    now = datetime.datetime.utcnow()
    lists = {}
    oskeys, sheets = {}, {}
    for o in OS:
        key = o[0]
        oskeys[key] = {'v': 1, 'available': True, 'active': True, 'title': o[5], 'version': o[6], 'group': 'os-' + key,
                       'policy_id': 'cis_%s_tailored_l1_server' % key, 'levels': ['L1', 'L2'], 'role': 'Server'}
        rules = {'_meta': {'v': 1, 'benchmark': 'xccdf_org.cisecurity.benchmarks_benchmark_%s_%s' % (o[6], key), 'version': o[6], 'profiles': ['L1_Server', 'L2_Server']}}
        for k in range(n_rules):
            c = check_cis(k)
            rules[c if c not in rules else '%s.%d' % (c, k)] = {'t': 'Control %s of the %s benchmark: ensure the setting is applied' % (c, o[5]), 'p': ['L1_Server', 'L2_Server'] if k % 3 else ['L2_Server'], 'm': k % 11 == 0}
        sheets['ciscat-bench-' + key] = rules
    lists['ciscat-oskeys'] = oskeys
    lists.update(sheets)
    status = {'scheduler': {'last_tick': iso_local(now - datetime.timedelta(minutes=1)), 'utc_offset': '+0000', 'version': '2.3.1', 'jobs': 2},
              'requests': {'processed': []}}
    for r in range(n_runs):
        t = now - datetime.timedelta(minutes=37 * r + 11)
        bad = r % 9 == 0
        status['job-r%d%02d' % (1798000000 + r * 2220, r % 100)] = {
            'label': 'Run now' if r % 3 else 'Monthly %s' % OS[r % 8][0], 'state': 'error' if bad else ('running' if r == 0 else 'ok'),
            'last_run': iso_local(t), 'finished_at': iso_local(t + datetime.timedelta(minutes=14)), 'sent': 50 if not bad else 20, 'failed': 3 if bad else 0, 'skipped': [], 'targets': ['*']}
    lists['ciscat-status'] = status
    hist = {}
    for d in range(n_days):
        day = (now - datetime.timedelta(days=n_days - 1 - d)).strftime('%Y-%m-%d')
        exp = {o[0]: max(1, n_agents * o[7] // 100) for o in OS}
        hist[day] = {'os': {k: {'expected': v, 'assessed': min(v, int(v * min(1.0, d / (n_days * 0.9)))), 'disconnected': v // 40} for k, v in exp.items()}}
    lists['ciscat-history'] = hist
    lists['ciscat-exclusions'] = {'e%02d' % k: {'v': 1, 'level': 'L1', 'os_key': OS[k % 8][0], 'owner': 'unix team', 'reason': 'scale test exclusion %d' % k, 'role': '', 'rule': check_cis(k * 3), 'scope': 'os', 'scope_value': OS[k % 8][0], 'ticket': 'CHG-%d' % k, 'updated_at': iso_local(now) + '+00:00', 'updated_by': 'admin'} for k in range(25)}
    lists['ciscat-targets'] = {o[0]: {'v': 1, 'group': 'os-' + o[0], 'updated_by': 'admin', 'updated_at': iso_local(now) + '+00:00'} for o in OS[:6]}
    lists['ciscat-schedule'] = {'jscale1': {'v': 1, 'label': 'Monthly all', 'type': 'monthly', 'day': 3, 'time': '22:00', 'targets': ['*'], 'agents': [], 'groups': [], 'wave_size': 50, 'wave_pause_s': 300, 'enabled': True, 'created_by': 'admin', 'created_at': iso_local(now) + '+00:00'},
                                'jscale2': {'v': 1, 'label': 'Weekly big group', 'type': 'weekly', 'weekday': 0, 'time': '23:00', 'targets': [], 'agents': [], 'groups': ['app-big'], 'wave_size': 50, 'wave_pause_s': 300, 'enabled': True, 'created_by': 'admin', 'created_at': iso_local(now) + '+00:00'}}
    return {k: render(v) for k, v in lists.items()}
