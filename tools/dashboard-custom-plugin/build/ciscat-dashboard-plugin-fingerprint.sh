#!/bin/bash
# Fingerprint of a STANDARD plugin folder, to save as <store>/<version>/stock.sha256 next to the custom zip
# built on top of that standard version. The plugin's own version number counts as @V@ in scripts and
# json, so the same code with another version number gives the same fingerprint.
#   ciscat-dashboard-plugin-fingerprint.sh /path/to/plugins/wazuh <version> > stock.sha256
set -eu
D=${1:?plugin folder}; V=${2:?version of that standard plugin, e.g. 4.14.12}
v=${V//./\\.}
cd "$D" && find . -type f ! -path './node_modules/*' ! -name '.osd-optimizer-cache' -print0 | sort -z | while IFS= read -r -d '' f; do
    case "$f" in
        *.js|*.json) printf '%s  %s\n' "$(sed "s/$v/@V@/g" "$f" | sha256sum | cut -d' ' -f1)" "$f" ;;
        *) printf '%s  %s\n' "$(sha256sum < "$f" | cut -d' ' -f1)" "$f" ;;
    esac
done
