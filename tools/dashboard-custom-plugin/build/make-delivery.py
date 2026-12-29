#!/usr/bin/env python3
"""Builds everything that goes to the dashboard server from this folder.

  python3 -I build/make-delivery.py --app-dir DIR/wazuhCustomTabs --version 4.14.10 --out OUTDIR

--app-dir  the built app plugin folder (the zip of `yarn build`, extracted; its manifest is
           set to "any OpenSearch Dashboards version", as the installer expects)
--version  the plugin build that goes into the text blocks (releases/<version>/)
--out      where the files are written

It rewrites install-wazuh-custom-tabs.sh in this folder (new payload and checksum), then writes:
  paste-00-scripts.txt, paste-01..NN-of-NN.txt, paste-99-install.txt   text blocks to paste in order
  paste-app-only-1-of-N.txt ... paste-app-only-run.txt                 the app alone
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


def keep_dir(rel: str, name: str) -> bool:
    """Only what the server needs from node_modules: no browser builds, tests, docs or links."""
    if name in ("test", "tests", "__tests__", "docs", "examples", ".bin", ".github"):
        return False
    if rel == "node_modules/pdfmake":
        return name in ("src", "build")
    return True


def keep_file(rel: str, name: str) -> bool:
    if name.endswith((".map", ".md", ".d.ts", ".ts.map")) and not name.endswith(".json"):
        return False
    if rel == "node_modules/pdfmake":
        return name == "package.json" or name == "LICENSE"
    if rel == "node_modules/pdfmake/build":
        return name == "vfs_fonts.js"
    return True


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
            rel = os.path.relpath(dirpath, app_dir)
            dirs[:] = sorted(d for d in dirs if keep_dir(rel, d))
            files = [f for f in files if keep_file(rel, f)]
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
    ap.add_argument("--app-part-bytes", type=int, default=0, help="size of each app-only block (default: the same as the other blocks)")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    payload = app_zip(a.app_dir)
    open(os.path.join(a.out, "app-payload.zip"), "wb").write(payload)
    app_installer = rewrite_app_installer(payload)

    # --- text blocks: scripts (small; the app installer travels inside the numbered parts)
    all_sh = open(os.path.join(ROOT, "install-all.sh")).read()
    off_sh = open(os.path.join(ROOT, "install-offline.sh")).read()
    s = "install -d -m 0755 /opt/wazuh-tools\n"
    s += "# parts of an earlier paste must not be mixed with the new ones\n"
    s += "rm -f /opt/wazuh-tools/parts/p*.b64 /opt/wazuh-tools/payload.tar\n"
    s += heredoc("/opt/wazuh-tools/install-all.sh", "EOF_0_INSTALL_ALL", all_sh)
    s += heredoc("/opt/wazuh-tools/install-offline.sh", "EOF_1_INSTALL_OFFLINE", off_sh)
    s += "chmod 0755 /opt/wazuh-tools/*.sh && echo \"scripts created in /opt/wazuh-tools: $(ls /opt/wazuh-tools | grep -v '^parts$\\|^payload\\|^builds\\|^stage\\|^app-parts' | tr '\\n' ' ')\"\n"
    open(os.path.join(a.out, "paste-00-scripts.txt"), "w").write(s)

    # --- text blocks: the plugin build of one version, as base64 parts
    v = a.version
    rel = os.path.join(ROOT, "releases", v)
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as t:
        installer_path = os.path.join(a.out, "install-wazuh-custom-tabs.sh")
        open(installer_path, "w").write(app_installer)
        members = [("", os.path.join(rel, ""), v)]
        members += [(n, os.path.join(rel, n), f"{v}/{n}") for n in
                    (f"wazuh-{v}.zip", f"wazuh-{v}.zip.sha256", f"stock-{v}.sha256")]
        members += [("install-wazuh-custom-tabs.sh", installer_path, "install-wazuh-custom-tabs.sh")]
        for name, full, arc in members:
            info = t.gettarinfo(full, arcname=arc)
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mtime = 0
            info.mode = 0o755 if (not name or name.endswith('.sh')) else 0o644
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
             f"rm -rf /opt/wazuh-tools/stage && install -d -m 0755 /opt/wazuh-tools/stage /opt/wazuh-tools/builds && "
             f"tar xf /opt/wazuh-tools/payload.tar -C /opt/wazuh-tools/stage && "
             f"rm -rf /opt/wazuh-tools/builds/{v} && cp -r /opt/wazuh-tools/stage/{v} /opt/wazuh-tools/builds/{v} && "
             f"install -m 0755 /opt/wazuh-tools/stage/install-wazuh-custom-tabs.sh /opt/wazuh-tools/install-wazuh-custom-tabs.sh && "
             f"rm -rf /opt/wazuh-tools/stage && "
             f"(cd /opt/wazuh-tools/builds/{v} && sha256sum -c wazuh-{v}.zip.sha256) && "
             f"echo \"build rebuilt: compare sha256 {zip_sha}\" && bash /opt/wazuh-tools/install-all.sh\n")
    open(os.path.join(a.out, "paste-99-install.txt"), "w").write(final)

    # --- app alone: the installer text in a few blocks, then a run block
    for old in os.listdir(a.out):
        if re.match(r"paste-app-only", old):
            os.remove(os.path.join(a.out, old))
    app_lines = app_installer.splitlines(keepends=True)
    app_chunks, cur, size = [], [], 0
    for line in app_lines:
        if size + len(line) > (a.app_part_bytes or PART_BYTES) and cur:
            app_chunks.append("".join(cur)); cur, size = [], 0
        cur.append(line); size += len(line)
    app_chunks.append("".join(cur))
    m = len(app_chunks)
    for i, body in enumerate(app_chunks, 1):
        text = "install -d -m 0755 /opt/wazuh-tools/app-parts\n"
        if i == 1:
            text += "rm -f /opt/wazuh-tools/app-parts/a*.txt\n"
        text += heredoc(f"/opt/wazuh-tools/app-parts/a{i:02d}.txt", f"EOF_APP_{i:02d}", body)
        text += (f"[ \"$(sha256sum /opt/wazuh-tools/app-parts/a{i:02d}.txt | cut -d' ' -f1)\" = \"{sha256(body.encode())}\" ]"
                 f" && echo \"app part {i} of {m}: OK\" || echo \"app part {i} of {m}: DAMAGED, paste this part again\"\n")
        open(os.path.join(a.out, f"paste-app-only-{i}-of-{m}.txt"), "w").write(text)
    run = (f"ls /opt/wazuh-tools/app-parts/a*.txt | wc -l | grep -qx {m} || echo \"WRONG NUMBER OF PARTS: expected {m}\"\n"
           f"cat /opt/wazuh-tools/app-parts/a*.txt > /opt/wazuh-tools/install-advanced-tools.sh && "
           f"[ \"$(sha256sum /opt/wazuh-tools/install-advanced-tools.sh | cut -d' ' -f1)\" = \"{sha256(app_installer.encode())}\" ] && "
           f"echo \"installer rebuilt: compare sha256 {sha256(app_installer.encode())}\" && bash /opt/wazuh-tools/install-advanced-tools.sh\n")
    open(os.path.join(a.out, "paste-app-only-run.txt"), "w").write(run)

    print(json.dumps({"app_payload_sha256": sha256(payload), "app_installer_sha256": sha256(app_installer.encode()), "app_parts": m, "payload_tar_sha256": sha256(tar),
                      "build_zip_sha256": zip_sha, "parts": n}, indent=1))


if __name__ == "__main__":
    main()
