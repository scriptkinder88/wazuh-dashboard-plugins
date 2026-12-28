#!/bin/bash
# Builds the one-file installer from this folder:
#   bash make-selfextracting.sh OUTPUT_FILE VERSION [VERSION ...]
#   bash make-selfextracting.sh wazuh-dashboard-custom.sh 4.14.10 4.14.11 4.14.12
# The result contains the installers, the app and the plugin builds of the given versions (releases/<v>/).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:?output file, for example wazuh-dashboard-custom.sh}; shift
[ $# -gt 0 ] || { echo "give at least one version, for example 4.14.10" >&2; exit 1; }
T=$(mktemp -d); trap 'case "$T" in /tmp/*|/var/tmp/*) rm -rf -- "$T" ;; esac' EXIT
N=wazuh-dashboard-custom
mkdir -p "$T/$N/builds"
for v in "$@"; do
    case "$v" in [0-9]*.[0-9]*.[0-9]*) ;; *) echo "not a version: $v" >&2; exit 1 ;; esac
    [ -f "$HERE/releases/$v/wazuh-$v.zip" ] || { echo "no build for $v in $HERE/releases" >&2; exit 1; }
    ( cd "$HERE/releases/$v" && sha256sum -c "wazuh-$v.zip.sha256" >/dev/null ) || { echo "checksum of $v does not match" >&2; exit 1; }
    cp -r "$HERE/releases/$v" "$T/$N/builds/"
done
cp "$HERE/install-all.sh" "$HERE/install-offline.sh" "$HERE/install-wazuh-custom-tabs.sh" "$HERE/docs/INSTALL.txt" "$T/$N/"
tar czf "$T/payload.tgz" -C "$T" "$N"
sha=$(sha256sum "$T/payload.tgz" | cut -d' ' -f1)
sed "s/@PAYLOAD_SHA@/$sha/" "$HERE/selfextract-header.sh" > "$OUT"
cat "$T/payload.tgz" >> "$OUT"
chmod 0755 "$OUT"
bash -n "$OUT" 2>/dev/null || true
echo "$OUT  $(wc -c < "$OUT") bytes  sha256 $(sha256sum "$OUT" | cut -d' ' -f1)"
