"""Stand-in manager for the GUI -> scheduler -> agents test: Wazuh API on 127.0.0.1:8090.
Lists are files in LISTS_DIR (as on a real manager, etc/lists); agents, groups and active response
come from the bridge's own FakeWazuh; whatever else the dashboard asks (login, API info) is passed on
to the API mock on 8080. Every active-response order is appended to AR_LOG."""
import json, os, sys, urllib.parse, urllib.request, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
BRIDGE = sys.argv[1]; ROOT = sys.argv[2]
sys.path.insert(0, os.path.join(BRIDGE, 'tests')); sys.path.insert(0, os.path.join(BRIDGE, 'bin'))
from fake_wazuh_api import FakeWazuh
LISTS = os.path.join(ROOT, 'lists'); AR_LOG = os.path.join(ROOT, 'ar.jsonl'); CALLS = os.path.join(ROOT, 'api-calls.log')
os.makedirs(LISTS, exist_ok=True)
agents = {}
for i in range(1, int(os.environ.get('N_AGENTS', '6')) + 1):
    grp = ['os-rhel7', 'app-sap'] if i <= 3 else ['os-rhel7']
    agents['%03d' % i] = {'name': 'rhel-%02d' % i, 'status': 'active' if i % 50 != 0 else 'disconnected', 'group': grp,
                          'os': {'platform': 'rhel', 'name': 'Red Hat Enterprise Linux', 'version': '7.9'}}
agents['000'] = {'name': 'manager', 'status': 'active', 'group': [], 'os': {'platform': 'rhel', 'name': 'Red Hat Enterprise Linux', 'version': '9'}}
fake = FakeWazuh(os.path.join(ROOT, 'shared'), agents)
class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def _send(self, code, payload, ctype='application/json'):
        self.send_response(code); self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(payload))); self.end_headers(); self.wfile.write(payload)
    def _do(self):
        u = urllib.parse.urlparse(self.path); q = dict(urllib.parse.parse_qsl(u.query))
        n = int(self.headers.get('Content-Length') or 0); data = self.rfile.read(n) if n else b''
        with open(CALLS, 'a') as f: f.write('%s %s\n' % (self.command, self.path))
        p = u.path
        if p == '/lists/files' and self.command == 'GET':
            names = sorted(x for x in os.listdir(LISTS) if q.get('search', '') in x)
            items = [{'filename': x, 'relative_dirname': 'etc/lists'} for x in names]
            return self._send(200, json.dumps({'error': 0, 'data': {'affected_items': items, 'total_affected_items': len(items), 'total_failed_items': 0, 'failed_items': []}}).encode())
        if p.startswith('/lists/files/'):
            name = os.path.basename(p)
            fp = os.path.join(LISTS, name)
            if self.command == 'GET':
                if not os.path.exists(fp): return self._send(404, b'{"error":1}')
                return self._send(200, open(fp, 'rb').read(), 'text/plain')
            if self.command == 'PUT':
                if os.path.exists(fp) and q.get('overwrite', 'false') != 'true': return self._send(400, b'{"error":1,"message":"exists"}')
                open(fp, 'wb').write(data)
                return self._send(200, json.dumps({'error': 0, 'data': {'affected_items': [name], 'total_affected_items': 1, 'total_failed_items': 0, 'failed_items': []}}).encode())
        if self.command == 'GET' and p.startswith('/agents/') and p.endswith('/config/syscheck/syscheck'):
            aid = p.split('/')[2]
            if aid not in agents: return self._send(404, json.dumps({'error': 1, 'message': 'no agent'}).encode())
            # what the agent runs: the stock directories plus the group's agent.conf directories
            conf = ''.join(fake.confs.get(g, '') for g in agents[aid]['group'])
            import re as _re
            dirs = [{'opts': ['check_all'], 'path': d.strip()} for d in _re.findall(r'<directories[^>]*>([^<]+)</directories>', conf) for d in d.split(',')] or [{'opts': ['check_all'], 'path': '/etc'}]
            ign = [i.strip() for i in _re.findall(r'<ignore[^>]*>([^<]+)</ignore>', conf)]
            return self._send(200, json.dumps({'error': 0, 'data': {'affected_items': [{'syscheck': {'directories': dirs, 'ignore': ign, 'frequency': 43200}}], 'total_affected_items': 1, 'total_failed_items': 0, 'failed_items': []}}).encode())
        if p == '/agents/group' and self.command in ('PUT', 'DELETE'):
            # bulk add / remove of agents to a group, as the Wazuh API does it (partial failures included)
            g = q.get('group_id', ''); ids = [i for i in q.get('agents_list', '').split(',') if i]
            affected, missing = [], []
            for i in ids:
                if i not in agents: missing.append(i); continue
                grp = agents[i]['group']
                if self.command == 'PUT' and g not in grp: grp.append(g)
                if self.command == 'DELETE' and g in grp: grp.remove(g)
                affected.append(i)
            failed = [{'error': {'code': 1701, 'message': 'Agent does not exist', 'remediation': 'Use a valid agent id'}, 'id': missing}] if missing else []
            return self._send(200, json.dumps({'error': 2 if failed else 0, 'message': 'partial' if failed else 'ok',
                'data': {'affected_items': affected, 'total_affected_items': len(affected), 'failed_items': failed, 'total_failed_items': len(missing)}}).encode())
        if p in ('/agents', '/groups') or p.startswith(('/groups/', '/agents/')) or p == '/active-response' or p.startswith('/sca/'):
            try:
                ctype = self.headers.get('Content-Type', '')
                body = (data.decode() if 'xml' in ctype else json.loads(data)) if data else None
                out, raw = fake.handle(self.command, p, q, body)
                if p == '/agents' and 'id!=000' in q.get('q', '') and isinstance(out, dict):
                    out['affected_items'] = [a for a in out['affected_items'] if a['id'] != '000']; out['total_affected_items'] = len(out['affected_items'])
                if p == '/active-response':
                    with open(AR_LOG, 'a') as f: f.write(json.dumps(fake.ar[-1]) + '\n')
                payload = out.encode() if raw else json.dumps({'error': 0, 'data': out}).encode()
                return self._send(200, payload)
            except AssertionError as e:
                return self._send(400, json.dumps({'error': 1, 'message': str(e)}).encode())
        # everything else (login, API info...): the API mock
        req = urllib.request.Request('http://127.0.0.1:8080' + self.path, data=data or None, method=self.command,
                                     headers={k: v for k, v in self.headers.items() if k.lower() in ('authorization', 'content-type')})
        try:
            r = urllib.request.urlopen(req, timeout=20); return self._send(r.status, r.read(), r.headers.get('Content-Type', 'application/json'))
        except urllib.error.HTTPError as e:
            return self._send(e.code, e.read())
    do_GET = do_POST = do_PUT = do_DELETE = _do
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', 8090), H).serve_forever()
