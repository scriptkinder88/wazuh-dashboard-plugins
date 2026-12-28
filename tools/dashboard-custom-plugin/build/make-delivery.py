#!/usr/bin/env python3
"""Builds everything that goes to the dashboard server from this folder.

  python3 -I build/make-delivery.py --app-dir DIR/wazuhCustomTabs --version 4.14.10 --out OUTDIR

--app-dir  the built app plugin folder (the zip of `yarn build`, extracted; its manifest is
           set to "any OpenSearch Dashboards version", as the installer expects)
--version  the plugin build that goes into the text blocks (releases/<version>/)
--out      where the files are written

It rewrites install-wazuh-custom-tabs.sh in this folder (new payload and checksum), then writes:
  paste-00-scripts.txt, paste-01..NN-of-NN.txt, paste-99-install.txt   text blocks to paste in order
  paste-app-only.txt                                                   the app alone, one block
  app-payload.zip                                                      the app zip inside the installer
"""
import argparse
import base64
import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PART_BYTES = 2_000_000          # size of one pasted block, about
STAMP = (2026, 1, 1, 0, 0, 0)   # fixed time: the same input gives the same zip


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64_lines(data: bytes) -> str:
    text = base64.b64encode(data).decode()
    return "".join(text[i:i + 76] + "\n" for i in range(0, len(text), 76))


def app_zip(app_dir: str) -> bytes:
    manifest = os.path.join(app_dir, "opensearch_dashboards.json")
    meta = json.load(open(manifest))
    assert meta["id"] == "wazuhCustomTabs" and meta["server"] is True, "unexpected manifest"
    # the built manifest names the platform it was compiled on; the app runs on any 2.x one
    meta["opensearchDashboardsVersion"] = "opensearchDashboards"
    manifest_text = json.dumps(meta, indent=2)
    buf = io.BytesIO()
    base = "opensearch-dashboards/wazuhCustomTabs"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        entries = []
        for dirpath, dirs, files in os.walk(app_dir):
            dirs[:] = sorted(d for d in dirs if d != "node_modules")
            rel = os.path.relpath(dirpath, app_dir)
            entries.append((os.path.normpath(os.path.join(base, rel)) if rel != "." else base, None))
            for name in sorted(files):
                entries.append((os.path.join(base, rel, name) if rel != "." else os.path.join(base, name),
                                os.path.join(dirpath, name)))
        for arc, src in sorted(entries):
            if src is None:
                info = zipfile.ZipInfo(arc + "/", STAMP)
                info.external_attr = (0o755 | 0o40000) << 16
                z.writestr(info, b"")
            else:
                assert not os.path.islink(src), "no links in the app: " + src
                info = zipfile.ZipInfo(arc, STAMP)
                info.external_attr = 0o644 << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                data = manifest_text.encode() if src == manifest else open(src, "rb").read()
                z.writestr(info, data)
    return buf.getvalue()


def rewrite_app_installer(payload: bytes) -> str:
    path = os.path.join(ROOT, "install-wazuh-custom-tabs.sh")
    text = open(path).read()
    head = text.split("\n__PAYLOAD__\n")[0]
    head = re.sub(r"^SHA=[0-9a-f]{64}$", "SHA=" + sha256(payload), head, flags=re.M)
    assert "SHA=" + sha256(payload) in head
    new = head + "\n__PAYLOAD__\n" + b64_lines(payload)
    open(path, "w").write(new)
    return new


def heredoc(dest: str, delim: str, body: str, mode: str = "") -> str:
    assert ("\n" + delim + "\n") not in ("\n" + body), "delimiter inside the text"
    return f"cat > {dest} <<'{delim}'\n{body}{'' if body.endswith(chr(10)) else chr(10)}{delim}\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app-dir", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    payload = app_zip(a.app_dir)
    open(os.path.join(a.out, "app-payload.zip"), "wb").write(payload)
    app_installer = rewrite_app_installer(payload)

    # --- text blocks: scripts
    all_sh = open(os.path.join(ROOT, "install-all.sh")).read()
    off_sh = open(os.path.join(ROOT, "install-offline.sh")).read()
    s = "install -d -m 0755 /opt/wazuh-tools\n"
    s += "# parts of an earlier paste must not be mixed with the new ones\n"
    s += "rm -f /opt/wazuh-tools/parts/p*.b64 /opt/wazuh-tools/payload.tar\n"
    s += heredoc("/opt/wazuh-tools/install-all.sh", "EOF_0_INSTALL_ALL", all_sh)
    s += heredoc("/opt/wazuh-tools/install-offline.sh", "EOF_1_INSTALL_OFFLINE", off_sh)
    s += heredoc("/opt/wazuh-tools/install-wazuh-custom-tabs.sh", "EOF_2_INSTALL_WAZUH_CUSTOM_TABS", app_installer)
    s += ("chmod 0755 /opt/wazuh-tools/*.sh && echo \"scripts created in /opt/wazuh-tools: "
          "$(ls /opt/wazuh-tools | grep -v '^parts$\\|^payload\\|^builds' | tr '\\n' ' ')\"\n")
    open(os.path.join(a.out, "paste-00-scripts.txt"), "w").write(s)

    # --- text blocks: the plugin build of one version, as base64 parts
    v = a.version
    rel = os.path.join(ROOT, "releases", v)
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as t:
        for name in [""] + [f"wazuh-{v}.zip", f"wazuh-{v}.zip.sha256", f"stock-{v}.sha256"]:
            full = os.path.join(rel, name)
            info = t.gettarinfo(full, arcname=f"{v}/{name}".rstrip("/"))
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mtime = 0
            info.mode = 0o755 if not name else 0o644
            if name:
                t.addfile(info, open(full, "rb"))
            else:
                t.addfile(info)
    tar = tar_buf.getvalue()
    zip_sha = sha256(open(os.path.join(rel, f"wazuh-{v}.zip"), "rb").read())
    lines = b64_lines(tar).splitlines(keepends=True)
    per = PART_BYTES // 77
    chunks = ["".join(lines[i:i + per]) for i in range(0, len(lines), per)]
    n = len(chunks)
    for old in os.listdir(a.out):
        if re.match(r"paste-\d\d-of-\d\d\.txt$", old):
            os.remove(os.path.join(a.out, old))
    for i, body in enumerate(chunks, 1):
        tag = f"{i:02d}"
        text = "install -d -m 0755 /opt/wazuh-tools/parts\n"
        text += heredoc(f"/opt/wazuh-tools/parts/p{tag}.b64", f"EOF_PART_{tag}", body)
        text += (f"[ \"$(sha256sum /opt/wazuh-tools/parts/p{tag}.b64 | cut -d' ' -f1)\" = \"{sha256(body.encode())}\" ]"
                 f" && echo \"part {tag} of {n:02d}: OK\" || echo \"part {tag} of {n:02d}: DAMAGED, paste this part again\"\n")
        open(os.path.join(a.out, f"paste-{tag}-of-{n:02d}.txt"), "w").write(text)
    final = (f"ls /opt/wazuh-tools/parts/p*.b64 | wc -l | grep -qx {n} || echo \"WRONG NUMBER OF PARTS: expected {n}\"\n"
             f"cat /opt/wazuh-tools/parts/p*.b64 | base64 -d > /opt/wazuh-tools/payload.tar && "
             f"[ \"$(sha256sum /opt/wazuh-tools/payload.tar | cut -d' ' -f1)\" = \"{sha256(tar)}\" ] && "
             f"install -d -m 0755 /opt/wazuh-tools/builds && tar xf /opt/wazuh-tools/payload.tar -C /opt/wazuh-tools/builds && "
             f"(cd /opt/wazuh-tools/builds/{v} && sha256sum -c wazuh-{v}.zip.sha256) && "
             f"echo \"build rebuilt: compare sha256 {zip_sha}\" && bash /opt/wazuh-tools/install-all.sh\n")
    open(os.path.join(a.out, "paste-99-install.txt"), "w").write(final)

    # --- app alone
    app_only = heredoc("/opt/wazuh-tools/install-advanced-tools.sh", "EOF_APP_ONLY", app_installer)
    app_only = "install -d -m 0755 /opt/wazuh-tools && " + app_only + "bash /opt/wazuh-tools/install-advanced-tools.sh\n"
    open(os.path.join(a.out, "paste-app-only.txt"), "w").write(app_only)

    print(json.dumps({"app_payload_sha256": sha256(payload), "payload_tar_sha256": sha256(tar),
                      "build_zip_sha256": zip_sha, "parts": n}, indent=1))


if __name__ == "__main__":
    main()
