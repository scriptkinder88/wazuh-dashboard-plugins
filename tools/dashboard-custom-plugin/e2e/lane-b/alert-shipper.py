#!/usr/bin/env python3
"""Stand-in for Filebeat in the lane B bench: ships /var/ossec/logs/alerts/alerts.json to the indexer.

Reads the file from the start, follows it (also across the daily rotation), and bulk-indexes every alert into
wazuh-alerts-4.x-YYYY.MM.DD like the Wazuh Filebeat module does. Credentials are read from a curl config file
(`user = "name:password"`), never from the command line.
usage: alert-shipper.py [--cfg /tmp/curl.cfg] [--url https://127.0.0.1:9200] [--file alerts.json]
"""
import argparse
import base64
import json
import re
import ssl
import time
import urllib.request


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cfg", default="/tmp/curl.cfg")
    ap.add_argument("--url", default="https://127.0.0.1:9200")
    ap.add_argument("--file", default="/var/ossec/logs/alerts/alerts.json")
    a = ap.parse_args()
    user = re.search(r'user\s*=\s*"([^"]+)"', open(a.cfg).read()).group(1)
    auth = "Basic " + base64.b64encode(user.encode()).decode()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))

    def bulk(lines):
        req = urllib.request.Request(a.url + "/_bulk", data=("\n".join(lines) + "\n").encode(), method="POST",
                                     headers={"Authorization": auth, "Content-Type": "application/x-ndjson"})
        with opener.open(req, timeout=60) as r:
            res = json.loads(r.read())
        return not res.get("errors")

    f = open(a.file, "rb")
    inode = None
    import os
    inode = os.fstat(f.fileno()).st_ino
    batch = []
    shipped = 0
    while True:
        line = f.readline()
        if line:
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            day = doc.get("timestamp", "")[:10].replace("-", ".") or time.strftime("%Y.%m.%d")
            batch.append(json.dumps({"index": {"_index": "wazuh-alerts-4.x-" + day}}))
            batch.append(line.decode().strip())
            if len(batch) >= 1000:
                if bulk(batch):
                    shipped += len(batch) // 2
                batch = []
            continue
        if batch:
            if bulk(batch):
                shipped += len(batch) // 2
            batch = []
        try:
            if os.stat(a.file).st_ino != inode:           # rotated: open the new file
                f.close()
                f = open(a.file, "rb")
                inode = os.fstat(f.fileno()).st_ino
        except OSError:
            pass
        time.sleep(2)


if __name__ == "__main__":
    main()
