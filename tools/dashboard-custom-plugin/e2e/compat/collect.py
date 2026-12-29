#!/usr/bin/env python3
"""Builds docs/COMPATIBILITY.md from the logs of the version matrix and of the upgrade chains (nothing typed by hand)."""
import re, glob, os, json, sys
C='/opt/e2e-bench/compat'; FT='/opt/e2e-bench/ft'
def vkey(v): return [int(x) for x in v.split('.')]
rows=[]
for f in sorted(glob.glob(C+'/full-*.log'), key=lambda p: vkey(os.path.basename(p)[5:-4])):
    v=os.path.basename(f)[5:-4]; t=open(f,errors='replace').read()
    def summ(mode=None):
        for m in re.finditer(r'\{"summary":\{[^\n]*', t):
            try: d=json.loads(m.group(0)[:m.group(0).rfind('}')+1])['summary']
            except Exception: continue
            if mode is None and 'mode' not in d: return d
            if mode and d.get('mode')==mode and d.get('tag')==v: return d
    s=summ(); st=summ('states'); al=summ('alerts'); rc=summ('recall')
    inv=re.search(r'"inventory":\{[^\n]*',t); invd=json.loads(inv.group(0)[len('"inventory":'):-1]) if inv else None
    plat=re.search(r'platform: "version":"([\d.]+)"',t); inst=re.search(r'^RESULT: (\w+)',t,re.M)
    bun=re.search(r'app bundle sha: (\w+)',t)
    if 'DOWNLOAD FAILED' in t: rows.append((v,'-','-','-','-','-','-','not downloadable (HTTP 403): not tested')); continue
    ok=lambda d: f"{d['passed']}/{d['passed']+d['failed']}" if d else 'missing'
    rows.append((v, plat.group(1) if plat else '?', inst.group(1) if inst else '?', ok(s), ok(rc), (f"{invd['controls']} controls, {invd['clicked']} clicks, {invd['clickProblems']} problems" if invd else 'missing'), ok(st)+' / '+ok(al), 'ok' if (s and s['failed']==0 and rc and rc['failed']==0 and st and st['failed']==0 and al and al['failed']==0 and invd and invd['clickProblems']==0 and (bun and bun.group(1))) else 'CHECK'))
out=[]
out.append('| Wazuh dashboard | OSD platform | installer | suite (screens, flows) | save+recall after restart | controls inventory | content checks (5.x data / 4.x data) | result |')
out.append('|---|---|---|---|---|---|---|---|')
for r in rows: out.append('| '+' | '.join(r)+' |')
chains=[]
for f in sorted(glob.glob(C+'/chain-*.log')):
    t=open(f,errors='replace').read(); name=os.path.basename(f)[6:-4].replace('-to-',' -> ')
    hops=t.count('\n-- hop'); done='== done chain' in t
    bad=len(re.findall(r'"failed":[1-9]|"lost":[1-9]|MISSING|VIEW DIFF|INVALID|DOWNLOAD FAILED',t)); rec=len(re.findall(r'"mode":"recall","tag":"[^"]*","passed":5,"failed":0',t))
    chains.append(f"| {name} | {hops} | {rec}/{hops} | {bad} | {'complete' if done else 'INCOMPLETE'} |")
print('# Compatibility of the Advanced tools app (generated from the test logs)\n')
print('Every row: clean install of the stock wazuh-dashboard package, the app installer, the full UI suite, then a saved-data recall after a dashboard restart, an inventory of every control (with a click on each harmless one) and the content checks.\n')
print('\n'.join(out)); print('\n## Upgrades (package upgrade over a running setup, app folder kept)\n')
print('| path | hops | recall 5/5 after the hop | problems | state |\n|---|---|---|---|---|'); print('\n'.join(chains))
