#!/usr/bin/env python3
"""Seeds the alerts index (official Wazuh template) with the SCA events of the first N agents of the fleet:
one check event per check plus a summary event per agent and policy. usage: seed_alerts.py <agents> [index]"""
import json, os, ssl, sys, urllib.request, base64, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scale_data as D
n = int(sys.argv[1]); index = sys.argv[2] if len(sys.argv) > 2 else 'wazuh-alerts-4.x-2026.12.29'
agents, _ = D.build_fleet(max(n, 1))
cred = [l.split('=', 1)[1].strip().strip('"') for l in open('/tmp/curl.cfg') if l.startswith('user')][0]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def post(body):
    req = urllib.request.Request('https://127.0.0.1:9200/_bulk', data=body.encode(), headers={'content-type': 'application/x-ndjson', 'authorization': 'Basic ' + base64.b64encode(cred.encode()).decode()})
    r = json.loads(urllib.request.urlopen(req, context=ctx, timeout=300).read())
    if r.get('errors'): print('bulk errors', [i for i in r['items'] if 'error' in list(i.values())[0]][:1])
buf, count = [], 0
now = datetime.datetime.utcnow()
for i in range(1, n + 1):
    a = agents[D.agent_id(i)]
    if a['status'] == 'never_connected': continue
    for pid, name, k, cc in D.policies_of(a):
        checks = D.checks_of(a, pid, k); p, f, inv = D.counts(checks)
        scan = 100000 + i; ts = (now - datetime.timedelta(minutes=5 + i % 50)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
        base = {'timestamp': ts, 'agent': {'id': a['id'], 'name': a['name'], 'ip': a['ip']}, 'rule': {'groups': ['sca'], 'description': 'SCA event'}}
        for c in checks:
            d = dict(base); d['data'] = {'sca': {'type': 'check', 'scan_id': str(scan), 'policy': name, 'check': {'id': str(c['id']), 'title': c['title'], 'result': c['result'], 'compliance': {'cis': c['cis'], 'cis_family': c['cis'].split('.')[0]}}}}
            if not cc: d['data']['sca']['policy_id'] = pid          # CIS-CAT check events carry only the policy name, as in Wazuh 4.x
            buf.append(json.dumps({'index': {'_index': index}})); buf.append(json.dumps(d)); count += 1
        d = dict(base); d['data'] = {'sca': {'type': 'summary', 'scan_id': str(scan), 'policy': name, 'policy_id': pid, 'total_checks': k, 'passed': p, 'failed': f, 'invalid': inv, 'score': int(100 * p / max(1, p + f))}}
        buf.append(json.dumps({'index': {'_index': index}})); buf.append(json.dumps(d)); count += 1
        if len(buf) >= 8000: post('\n'.join(buf) + '\n'); buf = []
if buf: post('\n'.join(buf) + '\n')
print('seeded', count, 'events for', n, 'agents')
