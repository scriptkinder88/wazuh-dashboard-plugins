#!/usr/bin/env python3
"""Stand-in Wazuh manager API for the scale test (HTTPS on 127.0.0.1:55000).
  python3 standin.py [N_AGENTS]            serves N agents (default 2000); /__reset?n=1654 rebuilds the fleet
  /__log?since=<ms>                        every API call since then: [t_ms, method, path?query, status, ms]
  /__reset?n=500&rate=1                    rate=1 answers 429 past 300 requests in 60 s, like the Wazuh API default
Not a security tool: any credentials are accepted."""
import base64, json, os, ssl, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scale_data as D

LOCK = threading.Lock()
S = {'n': 0, 'agents': {}, 'groups': {}, 'lists': {}, 'confs': {}, 'rate': False, 'sca': {}, 'log': [], 'window': []}


def reset(n, rate=False):
    with LOCK:
        S['n'] = n; S['rate'] = rate
        S['agents'], S['groups'] = D.build_fleet(n)
        S['lists'] = D.ciscat_lists(n)
        S['confs'] = {}
        for k, g in enumerate(sorted(S['groups'])):
            if g.startswith('app-') and k % 3 == 0:
                S['confs'][g] = '<agent_config>\n  <syscheck>\n    <directories check_all="yes">/etc/%s</directories>\n  </syscheck>\n</agent_config>\n' % g
        S['sca'] = {}; S['log'] = []; S['window'] = []


def b64(o):
    return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip('=')


def token():
    now = int(time.time())
    return '%s.%s.%s' % (b64({'typ': 'JWT', 'alg': 'ES512'}), b64({'iss': 'wazuh', 'aud': 'Wazuh API REST', 'nbf': now, 'exp': now + 900, 'sub': 'wazuh-wui', 'rbac_roles': [1], 'rbac_mode': 'white'}), 'c2ln')


def items(rows, total=None):
    return {'data': {'affected_items': rows, 'total_affected_items': len(rows) if total is None else total, 'total_failed_items': 0, 'failed_items': []}, 'message': 'ok', 'error': 0}


def proj(rec, select):
    if not select: return rec
    out = {}
    for f in select.split(','):
        cur, dst = rec, out
        parts = f.split('.')
        for i, p in enumerate(parts):
            if not isinstance(cur, dict) or p not in cur: break
            if i == len(parts) - 1: dst[p] = cur[p]
            else: cur = cur[p]; dst = dst.setdefault(p, {})
    return out


def page(rows, q):
    off = int(q.get('offset', 0)); lim = int(q.get('limit', 500))
    return rows[off:off + lim], len(rows)


def agent_rows(q, ids=None):
    sel = q.get('select')
    rows = [a for k, a in S['agents'].items() if ids is None or k in ids]
    if q.get('agents_list'):
        want = set(q['agents_list'].split(','))
        rows = [a for a in rows if a['id'] in want]
    if q.get('q'):
        for cond in q['q'].split(';'):
            if cond.startswith('id!='): rows = [a for a in rows if a['id'] != cond[4:]]
            elif cond.startswith('status='): rows = [a for a in rows if a['status'] == cond[7:]]
    if q.get('search'):
        s = q['search'].lower(); rows = [a for a in rows if s in a['name'].lower() or s in a['id']]
    rows = sorted(rows, key=lambda a: a['name'])
    sub, total = page(rows, q)
    return [proj({k: v for k, v in a.items() if k != 'osk'}, sel) for a in sub], total


def sca_policies(aid):
    if aid not in S['sca']:
        a = S['agents'][aid]; out = []
        for pid, name, n, cc in D.policies_of(a):
            checks = D.checks_of(a, pid, n); p, f, inv = D.counts(checks)
            out.append({'policy_id': pid, 'name': name, 'description': name, 'pass': p, 'fail': f, 'invalid': inv, 'total_checks': n,
                        'score': int(100 * p / max(1, p + f)), 'start_scan': '2026-12-29T00:00:00Z', 'end_scan': '2026-12-29T00:01:00Z', 'checks': checks})
        S['sca'][aid] = out
    return S['sca'][aid]


class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def send(self, code, body, ctype='application/json'):
        data = body if isinstance(body, bytes) else (json.dumps(body).encode() if not isinstance(body, str) else body.encode())
        self.send_response(code); self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)
        return code

    def err(self, code, msg, ecode=1000):
        return self.send(code, {'title': 'Error', 'detail': msg, 'error': ecode, 'message': msg})

    def handle_any(self):
        t0 = time.time(); u = urllib.parse.urlparse(self.path); q = dict(urllib.parse.parse_qsl(u.query)); p = u.path
        n = int(self.headers.get('Content-Length') or 0); raw = self.rfile.read(n) if n else b''
        if p.startswith('/__'):
            return self.admin(p, q)
        with LOCK:
            if S['rate']:
                w = [x for x in S['window'] if t0 - x < 60]; S['window'] = w
                if len(w) >= 300:
                    code = self.send(429, {'title': 'Too Many Requests', 'detail': 'Maximum number of requests per minute reached', 'error': 6000})
                    S['log'].append([int(t0 * 1000), self.command, self.path, code, 0]); return
                w.append(t0)
        try:
            code = self.route(p, q, raw)
        except KeyError:
            code = self.err(404, 'not found')
        with LOCK:
            S['log'].append([int(t0 * 1000), self.command, self.path, code, int((time.time() - t0) * 1000)])

    def admin(self, p, q):
        if p == '/__reset':
            reset(int(q.get('n', 2000)), q.get('rate') == '1'); return self.send(200, {'n': S['n'], 'groups': len(S['groups'])})
        if p == '/__mkgroup':        # group of `count` agents from id `start`, for the report scenarios
            name = q['name']; start = int(q.get('start', 1)); count = int(q['count'])
            ids = [D.agent_id(i) for i in range(start, start + count) if D.agent_id(i) in S['agents']]
            S['groups'][name] = list(ids)
            for i in ids:
                if name not in S['agents'][i]['group']: S['agents'][i]['group'].append(name)
            return self.send(200, {'group': name, 'count': len(ids)})
        if p == '/__log':
            since = int(q.get('since', 0)); return self.send(200, [r for r in S['log'] if r[0] >= since])
        return self.send(200, {'n': S['n'], 'groups': len(S['groups']), 'calls': len(S['log'])})

    def route(self, p, q, raw):
        m = self.command
        if p == '/security/user/authenticate':
            return self.send(200, token(), 'text/plain') if q.get('raw') == 'true' else self.send(200, {'data': {'token': token()}, 'error': 0})
        if p == '/' and m == 'GET':
            return self.send(200, {'data': {'title': 'Wazuh API REST', 'api_version': '4.14.10', 'revision': 40000, 'license_name': 'GPL 2.0', 'license_url': 'https://github.com/wazuh/wazuh/blob/v4.14.10/LICENSE', 'hostname': 'scale', 'timestamp': '2026-12-29T00:00:00Z'}, 'error': 0})
        if p == '/manager/info': return self.send(200, items([{'version': 'v4.14.10', 'type': 'server', 'path': '/var/ossec', 'max_agents': '14000', 'openssl_support': 'yes', 'tz_offset': '+0000', 'tz_name': 'UTC'}]))
        if p == '/cluster/status': return self.send(200, {'data': {'enabled': 'no', 'running': 'no'}, 'error': 0})
        if p == '/cluster/local/info': return self.send(200, items([{'node': 'node01', 'cluster': 'wazuh', 'type': 'master'}]))
        if p.startswith('/security/users/me'): return self.send(200, items([{'id': 2, 'username': 'wazuh-wui', 'allow_run_as': False, 'roles': [1]}]))
        if p == '/lists/files' and m == 'GET':
            names = sorted(k for k in S['lists'] if q.get('search', '') in k)
            rows = [{'filename': k, 'relative_dirname': 'etc/lists'} for k in names]; sub, tot = page(rows, q); return self.send(200, items(sub, tot))
        if p.startswith('/lists/files/'):
            name = p.rsplit('/', 1)[1]
            if m == 'GET':
                return self.send(200, S['lists'][name], 'text/plain') if name in S['lists'] else self.err(404, 'no list')
            if m == 'PUT':
                S['lists'][name] = raw.decode(); return self.send(200, items([name]))
        if p == '/agents' and m == 'GET':
            if q.get('agents_list') == '000':      # the manager itself, which the wazuh plugin asks for at login
                return self.send(200, items([{'id': '000', 'name': 'scale-manager', 'status': 'active', 'manager': 'scale-manager', 'node_name': 'node01', 'ip': '127.0.0.1', 'version': 'Wazuh v4.14.10', 'group': [], 'os': {'name': 'Oracle Linux Server', 'platform': 'ol', 'version': '9.4'}}]))
            rows, tot = agent_rows(q); return self.send(200, items(rows, tot))
        if p == '/agents/group' and m in ('PUT', 'DELETE'):
            g = q.get('group_id', ''); ids = [i for i in q.get('agents_list', '').split(',') if i]
            ok, miss = [], []
            for i in ids:
                a = S['agents'].get(i)
                if not a: miss.append(i); continue
                if m == 'PUT' and g not in a['group']: a['group'].append(g); S['groups'].setdefault(g, []).append(i)
                if m == 'DELETE' and g in a['group']: a['group'].remove(g); S['groups'][g].remove(i)
                ok.append(i)
            failed = [{'error': {'code': 1701, 'message': 'Agent does not exist', 'remediation': 'Use a valid agent id'}, 'id': miss}] if miss else []
            return self.send(200, {'error': 2 if failed else 0, 'message': 'partial' if failed else 'ok', 'data': {'affected_items': ok, 'total_affected_items': len(ok), 'failed_items': failed, 'total_failed_items': len(miss)}})
        if p.startswith('/agents/') and p.endswith('/config/syscheck/syscheck'):
            aid = p.split('/')[2]; a = S['agents'][aid]
            dirs = [{'opts': ['check_all'], 'path': '/etc'}] + [{'opts': ['check_all'], 'path': '/etc/' + g} for g in a['group'] if g in S['confs']]
            return self.send(200, items([{'syscheck': {'directories': dirs, 'ignore': [], 'frequency': 43200}}]))
        if p == '/groups' and m == 'GET':
            rows = [{'name': g, 'count': len(ids), 'mergedSum': 'm%08x' % D.h('m', g), 'configSum': 'c%08x' % D.h('c', g, S['confs'].get(g, ''))} for g, ids in sorted(S['groups'].items())]
            if q.get('search'): rows = [r for r in rows if q['search'] in r['name']]
            sub, tot = page(rows, q); return self.send(200, items([proj(r, q.get('select')) for r in sub], tot))
        if p == '/groups' and m == 'POST':
            g = json.loads(raw)['group_id']; S['groups'].setdefault(g, []); return self.send(200, {'data': {'affected_items': [g], 'total_affected_items': 1}, 'message': 'ok', 'error': 0})
        if p == '/groups' and m == 'DELETE':
            for g in q.get('groups_list', '').split(','): S['groups'].pop(g, None)
            return self.send(200, items(q.get('groups_list', '').split(',')))
        if p.startswith('/groups/'):
            parts = p.split('/'); g = parts[2]
            if g not in S['groups']: return self.err(400, 'The group does not exist', 1710)
            if len(parts) == 4 and parts[3] == 'agents':
                rows, tot = agent_rows(q, set(S['groups'][g])); return self.send(200, items(rows, tot))
            if len(parts) == 5 and parts[3] == 'files' and parts[4] == 'agent.conf':
                if m == 'GET': return self.send(200, S['confs'].get(g, '<agent_config>\n\n</agent_config>\n'), 'text/plain')
                if m == 'PUT': S['confs'][g] = raw.decode(); return self.send(200, items([g]))
            if len(parts) == 4 and parts[3] == 'configuration':
                if m == 'PUT': S['confs'][g] = raw.decode(); return self.send(200, items([g]))
                return self.send(200, items([{'filters': {}, 'config': []}]))
            if len(parts) == 4 and parts[3] == 'files': return self.send(200, items([{'filename': 'agent.conf', 'hash': 'c%08x' % D.h('c', g, S['confs'].get(g, ''))}]))
        if p == '/active-response' and m == 'PUT': return self.send(200, items(['ok']))
        if p.startswith('/sca/'):
            parts = p.split('/'); aid = parts[2]
            if aid not in S['agents']: return self.err(404, 'no agent')
            if S['agents'][aid]['status'] == 'never_connected': return self.err(400, 'Error retrieving data from Wazuh DB: There is no database for agent %s. Please check if the agent has connected to the manager' % aid, 2007)
            pols = sca_policies(aid)
            if len(parts) == 3: return self.send(200, items([{k: v for k, v in x.items() if k != 'checks'} for x in pols]))
            pol = [x for x in pols if x['policy_id'] == parts[4]]
            if not pol: return self.err(404, 'no policy')
            rows, tot = page(pol[0]['checks'], q)
            return self.send(200, items([{'id': c['id'], 'policy_id': parts[4], 'title': c['title'], 'description': c['description'], 'rationale': c['rationale'], 'remediation': c['remediation'],
                                          'compliance': [{'key': 'cis', 'value': c['cis']}], 'rules': [], 'condition': 'all', 'result': c['result']} for c in rows], tot))
        if p.startswith('/syscheck/'):
            parts = p.split('/'); aid = parts[2]
            if len(parts) == 4: return self.send(200, items([{'start': '2026-12-29T00:00:00Z', 'end': '2026-12-29T00:10:00Z'}]))
            rows = [{'file': '/etc/%s/file%d.conf' % (aid, k)} for k in range(int(q.get('limit', 50)))]
            return self.send(200, items(rows, 5000))
        return self.send(200, items([]))

    do_GET = do_POST = do_PUT = do_DELETE = handle_any

    def log_message(self, *a): pass


if __name__ == '__main__':
    reset(int(sys.argv[1]) if len(sys.argv) > 1 else 2000)
    srv = ThreadingHTTPServer(('127.0.0.1', 55000), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain('/opt/scale/cert.pem', '/opt/scale/key.pem')
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
