#!/bin/bash
# One-shot installer, no file to copy: writes the post-update script, its settings and the dnf trigger, then runs it.
#   [COMPAT=warn|strict|off] bash install-offline.sh   (root)
# Nothing is downloaded: the builds are read from /opt/ciscat/dashboard-plugins/<version>/ (put there by hand),
# and the dnf plugin that starts the hook is NOT installed here (see "dnf trigger" in the output).
# The package updates themselves (dnf) are not touched.
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
COMPAT_GIVEN=${COMPAT:-}; COMPAT=${COMPAT:-warn}
case "$COMPAT" in warn|strict|off) ;; *) echo "COMPAT: warn, strict or off" >&2; exit 1 ;; esac
R=${ROOT:-}
install -d -m 0755 "$R/usr/local/sbin" "$R/etc/dnf/plugins/post-transaction-actions.d"
cat > "$R/usr/local/sbin/ciscat-dashboard-plugin-reapply.sh" <<'HOOK_EOF'
#!/bin/bash
# Puts the customised "wazuh" dashboard plugin back after wazuh-dashboard was installed/updated.
# Started by dnf (post-transaction-actions) as root. It never fails the update.
#
# Store (root only), one folder per Wazuh version the plugin was built for:
#   $STORE/<version>/wazuh.zip          plugin built for that version
#   $STORE/<version>/wazuh.zip.sha256   its checksum
#   $STORE/<version>/stock.sha256       fingerprint of the STANDARD plugin of that version
#                                       (made by ciscat-dashboard-plugin-fingerprint.sh)
# 1. exact: a zip for the installed version -> installed with the platform's plugin tool.
# 2. compat: no zip for it -> the newest zip of an older version of the same 4.x line is put
#    on top with its version label changed to the installed one. The standard plugin that dnf
#    just installed is compared with the fingerprint first and the differences are logged:
#    COMPAT=warn (default) applies anyway; COMPAT=strict only when no code file differs
#    (only the version files); COMPAT=off never.
# Settings (optional, /etc/ciscat-dashboard-plugin.conf, KEY=value read as data):
#   STORE MARKER DASH_DIR DASH_USER SERVICE COMPAT RESTART
#   RESTART=yes (default): the hook stops and starts the dashboard around the change and rolls back if it does not stay up;
#   RESTART=no: the dashboard is not touched, restart it by hand (the running service keeps the old pages until then).
umask 077
CONF="${CISCAT_DP_CONF:-/etc/ciscat-dashboard-plugin.conf}"
STORE=/opt/ciscat/dashboard-plugins; MARKER='fim-host-'; COMPAT=warn; RESTART=yes
DASH_DIR=/usr/share/wazuh-dashboard; DASH_USER=wazuh-dashboard; SERVICE=wazuh-dashboard
if [ -f "$CONF" ]; then
    while IFS='=' read -r k v || [ -n "$k" ]; do
        v=${v%\"}; v=${v#\"}; v=${v%\'}; v=${v#\'}                  # KEY="value" and KEY='value' are accepted
        case "$k" in STORE|MARKER|DASH_DIR|DASH_USER|SERVICE|COMPAT|RESTART) eval "$k=\$v" ;; esac
    done < "$CONF"
fi
LOG="${CISCAT_DP_LOG:-/var/log/ciscat-dashboard-plugin.log}"
BACKUP="${CISCAT_DP_BACKUP:-/var/lib/ciscat-dashboard-plugin/backup}"

say() { local m; m=$(printf '%s' "$*" | tr -d '\000-\037'); printf '%s %s\n' "$(date '+%F %T')" "$m" >> "$LOG"; logger -t ciscat-dashboard-plugin -p daemon.warning -- "$m" 2>/dev/null; }
fail() { say "NOT APPLIED: $*"; exit 0; }       # exit 0: the package update must go on

# settings that are wrong must stop the hook, not make it do something else
case "$COMPAT" in warn|strict|off) ;; *) fail "COMPAT must be warn, strict or off (it is '$COMPAT'): nothing applied" ;; esac
RESTART=${CISCAT_DP_RESTART:-$RESTART}
case "$RESTART" in yes|no) ;; *) fail "RESTART must be yes or no (it is '$RESTART'): nothing applied" ;; esac
[ -n "$MARKER" ] || fail "MARKER is empty: the check of the custom code would prove nothing"
case "$DASH_DIR" in /|"") fail "DASH_DIR is empty or /" ;; /*) ;; *) fail "DASH_DIR must be an absolute path" ;; esac
case "$STORE" in /|"") fail "STORE is empty or /" ;; /*) ;; *) fail "STORE must be an absolute path" ;; esac

ver=$(rpm -q --qf '%{VERSION}' wazuh-dashboard 2>/dev/null) || fail "wazuh-dashboard is not installed"
case "$ver" in 4.*) ;; *) fail "version $ver is not 4.x" ;; esac
P="$DASH_DIR/plugins/wazuh"; TOOL="$DASH_DIR/bin/opensearch-dashboards-plugin"

if [ "${1:-}" = "--check" ]; then          # read-only verification
    rc=0
    echo "dashboard version:   $ver"
    if grep -rqF -- "$MARKER" "$P/target/public" 2>/dev/null; then echo "custom code in bundle: YES"
    else echo "custom code in bundle: NO"; rc=1; fi
    if systemctl is-active --quiet "$SERVICE"; then echo "service $SERVICE:   running"
    else echo "service $SERVICE:   NOT running"; rc=1; fi
    started=$(date -d "$(systemctl show -p ActiveEnterTimestamp --value "$SERVICE" 2>/dev/null)" +%s 2>/dev/null || echo 0)
    changed=$(stat -c %Z "$P/opensearch_dashboards.json" 2>/dev/null || echo 0)
    if [ "$changed" -gt "$started" ]; then echo "restart needed:     YES (the plugin changed after the service started: systemctl restart $SERVICE)"; else echo "restart needed:     no"; fi
    echo "hook:                $(ls /etc/dnf/plugins/post-transaction-actions.d/ciscat-dashboard-plugin.action 2>/dev/null || echo MISSING)"
    if rpm -q python3-dnf-plugin-post-transaction-actions >/dev/null 2>&1; then echo "dnf trigger:        ACTIVE (the dnf plugin is installed)"; else echo "dnf trigger:        NOT ACTIVE: package python3-dnf-plugin-post-transaction-actions is not installed; after each wazuh-dashboard update run this script by hand"; fi
    echo "zips in store:       $(ls "$STORE"/*/wazuh.zip 2>/dev/null | sed "s#$STORE/##; s#/wazuh.zip##" | tr '\n' ' ')"
    echo "last log:            $(tail -1 "$LOG" 2>/dev/null)"
    exit $rc
fi

# the store must belong to root, or the checks below prove nothing
checkstore() {
    for p in "$@"; do
        [ -e "$p" ] || return 1
        [ "$(stat -c %u "$p")" = "${CISCAT_DP_UID:-0}" ] || { say "$p is not owned by root"; return 1; }
        [ -z "$(find "$p" -maxdepth 0 -perm /022)" ] || { say "$p is writable by group or others"; return 1; }
    done
}
# sha256 of files; in scripts and json the plugin's own version number counts as @V@, so a release that only
# changes the version gives the same fingerprint: fingerprint <folder> <version> [list of ./paths to take]
fingerprint() {
    local v=${2//./\\.} f
    (cd "$1" && { if [ -n "${3:-}" ]; then sort "$3" | tr '\n' '\0'; else find . -type f ! -path './node_modules/*' ! -name '.osd-optimizer-cache' -print0 | sort -z; fi; } | while IFS= read -r -d '' f; do
        case "$f" in
            *.js|*.json) printf '%s  %s\n' "$(sed "s/$v/@V@/g" "$f" | sha256sum | cut -d' ' -f1)" "$f" ;;
            *) printf '%s  %s\n' "$(sha256sum < "$f" | cut -d' ' -f1)" "$f" ;;
        esac
    done)
}

[ ! -f "$CONF" ] || checkstore "$CONF" || fail "the settings file $CONF is not safe"
exec 9>/var/lock/ciscat-dashboard-plugin.lock 2>/dev/null && { flock -n 9 || fail "another run of this hook is in progress"; }
dir="$STORE/$ver"; zip="$dir/wazuh.zip"; mode=exact
if [ ! -f "$zip" ]; then                              # compat: newest older zip of the same x.y line
    [ "$COMPAT" = off ] && fail "no plugin build for $ver in $dir (compat mode is off)"
    xy=${ver%.*}; best=
    for d in "$STORE/$xy".*/; do
        v=$(basename "$d"); [ -f "$d/wazuh.zip" ] || continue
        [ "$v" != "$ver" ] && [ "$(printf '%s\n%s\n' "$v" "$ver" | sort -V | head -1)" = "$v" ] && best=$(printf '%s\n%s\n' "$best" "$v" | sort -V | tail -1)
    done
    best=$(echo "$best" | tr -d '[:space:]')
    [ -n "$best" ] || fail "no plugin build for $ver or an older $xy.x in $STORE: the standard plugin stays"
    dir="$STORE/$best"; zip="$dir/wazuh.zip"; mode=compat
fi
checkstore "$STORE" "$dir" "$zip" "$zip.sha256" || fail "the store is not safe: $dir"
want=$(awk '{print $1; exit}' "$zip.sha256"); have=$(sha256sum "$zip" | awk '{print $1}')
if ! { [ -n "$want" ] && [ "$want" = "$have" ]; }; then
    fail "SHA-256 of $zip does not match its .sha256 file"
fi

# an archive with links, absolute paths or ".." is refused before anything is extracted
unzip -Z1 "$zip" 2>/dev/null | grep -qE '(^/|(^|/)\.\.(/|$))' && fail "$zip has absolute or .. paths"
unzip -Z "$zip" 2>/dev/null | grep -q '^l' && fail "$zip contains symbolic links"
pj=$(unzip -Z1 "$zip" 2>/dev/null | grep -m1 -E '^[^/]+/wazuh/package\.json$')
zver=$([ -n "$pj" ] && unzip -p "$zip" "$pj" 2>/dev/null | sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' | head -1)
[ -d "$P" ] || fail "$P not found"
if [ "$mode" = exact ]; then
    [ "$zver" = "$ver" ] || fail "the zip is for ${zver:-an unknown version}, the dashboard is $ver"
else
    [ "$zver" = "$(basename "$dir")" ] || fail "the zip in $dir is for ${zver:-an unknown version}"
    # what changed in the standard plugin that was just installed, compared with its older version
    if [ -f "$dir/stock.sha256" ] && checkstore "$dir/stock.sha256"; then
        # only the files the package owns: after an update the folder also holds files of the previous custom plugin
        W=$(mktemp -d "${CISCAT_DP_TMP:-/tmp}/dp.XXXXXX") || fail "cannot create a temporary folder"
        own="$W/own"; now="$W/now"
        rpm -ql wazuh-dashboard 2>/dev/null | grep "^$P/" | while IFS= read -r f; do
            [ -f "$f" ] && case "$f" in "$P"/node_modules/*|*/.osd-optimizer-cache) ;; *) echo ".${f#$P}" ;; esac; done > "$own"
        if [ -s "$own" ]; then fingerprint "$P" "$ver" "$own" > "$now"; else fingerprint "$P" "$ver" > "$now"; fi
        changed=$(diff <(sed 's/  /\t/' "$dir/stock.sha256" | sort) <(sed 's/  /\t/' "$now" | sort) | sed -n 's/^[<>] [^\t]*\t//p' | sort -u)
        rm -rf "$W"
        code=$(echo "$changed" | grep -v -E '(^|/)(opensearch_dashboards\.json|package\.json)$|\.br$|\.gz$' | grep . )
        ncode=$(echo "$code" | grep -c .)
        say "compat $ver on top of the $(basename "$dir") build: $ncode code file(s) of the standard plugin differ: $(echo "$code" | tr '\n' ' ' | cut -c1-300)"
        [ "$COMPAT" = strict ] && [ "$ncode" -gt 0 ] && fail "COMPAT=strict: the standard plugin $ver changed in $ncode code file(s); a build for $ver is needed"
    else
        [ "$COMPAT" = strict ] && fail "COMPAT=strict: no stock.sha256 in $dir, cannot tell what changed"
        say "compat $ver on top of the $(basename "$dir") build: no stock fingerprint, differences unknown"
    fi
fi

run() { runuser -u "$DASH_USER" -- "$@"; }
mkdir -p "$BACKUP" || fail "cannot create $BACKUP"
bk="$BACKUP/wazuh-$ver-$(date +%Y%m%d%H%M%S)-$$"
rev=$(sed -n 's/^ *"revision": *"\([^"]*\)".*/\1/p' "$P/package.json" 2>/dev/null | head -1)
svc_stop() { [ "$RESTART" = yes ] && systemctl stop "$SERVICE" 2>/dev/null; return 0; }
svc_start() { [ "$RESTART" = yes ] || return 0; systemctl start "$SERVICE"; }
svc_stop
cp -a "$P" "$bk" || { svc_start; fail "cannot back up the plugin"; }
rollback() {
    rm -rf "$P"
    if cp -a "$bk" "$P"; then
        ! command -v restorecon >/dev/null 2>&1 || restorecon -R "$P" >/dev/null 2>&1 || say "restorecon failed on $P after the rollback"
        svc_start
        fail "$1: the standard plugin was put back ($bk)"
    fi
    svc_start 2>/dev/null
    fail "$1: AND THE ROLLBACK COPY FAILED: restore $P from $bk by hand"
}
if [ "$mode" = exact ]; then
    # the platform's tool runs as the dashboard user, which cannot read the root-only store: it gets a copy
    # of the zip that was just verified, in a folder only that user can read
    X=$(mktemp -d) || rollback "cannot create a temporary folder"
    cp "$zip" "$X/wazuh.zip" && chown -R "$DASH_USER": "$X" && chmod 700 "$X" || { rm -rf "$X"; rollback "cannot prepare the zip for the installer"; }
    run "$TOOL" remove wazuh >>"$LOG" 2>&1 || { rm -rf "$X"; rollback "remove failed"; }
    run "$TOOL" install "file://$X/wazuh.zip" >>"$LOG" 2>&1 || { rm -rf "$X"; rollback "install failed"; }
    rm -rf "$X"
    ! command -v restorecon >/dev/null 2>&1 || restorecon -R "$P" >/dev/null 2>&1 || say "restorecon failed on $P: check SELinux labels"
else
    T=$(mktemp -d) || rollback "cannot create a temporary folder"
    unzip -q "$zip" -d "$T" || { rm -rf "$T"; rollback "cannot unzip $zip"; }
    N="$T/$(dirname "$pj")"
    # same plugin, label of the installed version; valid on the installed platform whatever its minor
    sed -i "0,/\"version\": *\"[^\"]*\"/s//\"version\": \"$ver-${rev:-00}\"/; 0,/\"opensearchDashboardsVersion\": *\"[^\"]*\"/s//\"opensearchDashboardsVersion\": \"opensearchDashboards\"/" "$N/opensearch_dashboards.json"
    sed -i "0,/\"version\": *\"[^\"]*\"/s//\"version\": \"$ver\"/; 0,/\"revision\": *\"[^\"]*\"/s//\"revision\": \"${rev:-00}\"/" "$N/package.json"
    rm -rf "$P" && mv "$N" "$P" && chown -R "$DASH_USER": "$P" && chmod -R go-w "$P" || { rm -rf "$T"; rollback "cannot put the plugin in place"; }
    # mv keeps the SELinux label of /tmp: give the files the label that belongs to this path
    ! command -v restorecon >/dev/null 2>&1 || restorecon -R "$P" >/dev/null 2>&1 || say "restorecon failed on $P: check SELinux labels"
    rm -rf "$T"
fi
grep -rqF -- "$MARKER" "$P/target/public" 2>/dev/null || rollback "the custom code is not in the new plugin"
svc_start || rollback "the dashboard did not start"
if [ "$RESTART" = yes ]; then
    # a Type=simple service is "active" at once: it must stay active while the plugins load
    w=${CISCAT_DP_WAIT:-45}
    while [ "$w" -gt 0 ]; do
        systemctl is-active --quiet "$SERVICE" || rollback "the dashboard stopped within ${CISCAT_DP_WAIT:-45} seconds of the start"
        sleep 1; w=$((w - 1))
    done
    systemctl is-active --quiet "$SERVICE" || rollback "the dashboard is not running"
fi
say "APPLIED custom plugin ($mode) for $ver from the $(basename "$dir") build (sha256 $have); previous plugin kept in $bk$([ "$RESTART" = yes ] || echo "; service NOT restarted: restart it by hand")"
ls -dt "$BACKUP"/wazuh-* 2>/dev/null | tail -n +4 | xargs -r rm -rf
exit 0
HOOK_EOF
chmod 0750 "$R/usr/local/sbin/ciscat-dashboard-plugin-reapply.sh"
cat > "$R/usr/local/sbin/ciscat-dashboard-plugin-fingerprint.sh" <<'FP_EOF'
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
FP_EOF
chmod 0750 "$R/usr/local/sbin/ciscat-dashboard-plugin-fingerprint.sh"
umask 077
# an existing settings file is kept (it may hold STORE, DASH_DIR, DASH_USER, SERVICE); COMPAT is changed only when given
C="$R/etc/ciscat-dashboard-plugin.conf"
if [ -f "$C" ]; then
    [ -z "${COMPAT_GIVEN:-}" ] || { grep -v '^COMPAT=' "$C" > "$C.new" || true; echo "COMPAT=$COMPAT" >> "$C.new"; mv "$C.new" "$C"; }
else
    { echo "MARKER=fim-host-"; echo "COMPAT=$COMPAT"; } > "$C"
fi
chown root:root "$C" 2>/dev/null || true; chmod 0600 "$C"
A="$R/etc/dnf/plugins/post-transaction-actions.d/ciscat-dashboard-plugin.action"
# state "in" = package installed, upgraded or reinstalled (the plugin knows only in, out and any)
echo "wazuh-dashboard:in:/usr/local/sbin/ciscat-dashboard-plugin-reapply.sh" > "$A"
chmod 0644 "$A"
if [ -z "$R" ]; then
    # nothing is downloaded here: the dnf plugin that starts the hook comes with your own package patching
    if rpm -q python3-dnf-plugin-post-transaction-actions >/dev/null 2>&1; then
        echo "dnf trigger: active (the dnf plugin is installed)"
    else
        echo "dnf trigger: NOT active. Package python3-dnf-plugin-post-transaction-actions is not installed and this installer does not download anything."
        echo "             The trigger file is in place and starts working as soon as the package is installed (for example by your patching)."
        echo "             Until then, after each wazuh-dashboard update run: /usr/local/sbin/ciscat-dashboard-plugin-reapply.sh"
    fi
    /usr/local/sbin/ciscat-dashboard-plugin-reapply.sh
    echo "---- log"; tail -3 /var/log/ciscat-dashboard-plugin.log 2>/dev/null
    echo "---- check"; /usr/local/sbin/ciscat-dashboard-plugin-reapply.sh --check && echo "RESULT: OK" || { echo "RESULT: FAILED (see log above)"; exit 1; }
else
    echo "installed under $R (test)"
fi
