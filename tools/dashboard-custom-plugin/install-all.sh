#!/bin/bash
# One command on the Wazuh dashboard server (root):
#   tar xzf wazuh-custom-4.14.10-bundle.tgz && bash wazuh-custom-4.14.10/install-all.sh
# 1. checks every build in builds/ against its checksum and puts it in the store
# 2. installs the post-update hook and the dnf trigger, and applies the plugin for the installed version
# 3. installs the "Advanced tools" app (restarts the dashboard)
# Nothing is downloaded, except the dnf plugin "post-transaction-actions" when it is missing (your normal repositories).
set -eu
cd "$(dirname "$0")"
# the dashboard is NOT restarted unless asked: bash install-all.sh --restart
case "${1:-}" in "") RESTART=no ;; --restart) RESTART=yes ;; *) echo "usage: bash install-all.sh [--restart]" >&2; exit 1 ;; esac
export RESTART CISCAT_DP_RESTART=$RESTART
B=builds; [ -d "$B" ] || B=releases      # the bundle has builds/, the repository folder has releases/
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
rpm -q wazuh-dashboard >/dev/null 2>&1 || { echo "wazuh-dashboard is not installed on this host" >&2; exit 1; }
echo "   Compare the sha256 values printed below with the ones you were given separately (the checksum files in the bundle only detect damage)."
echo "== 1/3 builds -> /opt/ciscat/dashboard-plugins"
install -d -m 0700 /opt/ciscat/dashboard-plugins
n=0
for d in "$B"/*/; do
    v=$(basename "$d"); [ -f "$d/wazuh-$v.zip" ] || continue
    ( cd "$d" && sha256sum -c "wazuh-$v.zip.sha256" >/dev/null ) || { echo "checksum of $v does not match: the bundle is damaged" >&2; exit 1; }
    s=/opt/ciscat/dashboard-plugins/$v
    install -d -m 0700 "$s"
    install -m 600 "$d/wazuh-$v.zip" "$s/wazuh.zip"
    install -m 600 "$d/stock-$v.sha256" "$s/stock.sha256"
    ( cd "$s" && sha256sum wazuh.zip > wazuh.zip.sha256 && chmod 600 wazuh.zip.sha256 )
    echo "   $v ok  sha256 $(sha256sum "$d/wazuh-$v.zip" | cut -d" " -f1)"; n=$((n + 1))
done
[ "$n" -gt 0 ] || { echo "no build found in $B/" >&2; exit 1; }
echo "== 2/3 hook, dnf trigger, plugin for the installed version ($(rpm -q --qf '%{VERSION}' wazuh-dashboard))"
bash install-offline.sh
echo "== 3/3 Advanced tools app"
bash install-wazuh-custom-tabs.sh
echo "== done. Log: /var/log/ciscat-dashboard-plugin.log"
tail -2 /var/log/ciscat-dashboard-plugin.log
[ "$RESTART" = yes ] || echo "== The dashboard was NOT restarted. When you are ready: systemctl restart wazuh-dashboard   (until then the running service still shows the old pages)"
