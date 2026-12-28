#!/bin/bash
# One file that installs the customised Wazuh dashboard plugin and the "Advanced tools" app, and keeps the
# plugin after every dnf update of wazuh-dashboard. Everything is inside this file; nothing is downloaded.
#
#   bash THIS_FILE                  install or update (as root, on the dashboard server)
#   bash THIS_FILE --check          verify only, change nothing
#   bash THIS_FILE --restart        install and also restart the dashboard (by default it is NOT restarted)
#   bash THIS_FILE --extract DIR    unpack the content into DIR and stop
#
# It unpacks into a private folder under /opt (never from /root or a home folder), runs the installer from
# there and removes the folder at the end.
set -eu
PAYLOAD_SHA=@PAYLOAD_SHA@
SELF=$(readlink -f "$0")
die() { echo "ERROR: $*" >&2; exit 1; }

mode=install; DEST=; RESTARTARG=
case "${1:-}" in
    "") ;;
    --check) mode=check ;;
    --restart) mode=install; RESTARTARG=--restart ;;
    --extract) mode=extract; DEST=${2:-}; [ -n "$DEST" ] || die "--extract needs a folder" ;;
    *) die "usage: bash $(basename "$SELF") [--check | --restart | --extract DIR]" ;;
esac
[ "$(id -u)" = 0 ] || die "run as root"

line=$(grep -a -n -m1 '^__PAYLOAD_BELOW__$' "$SELF" | cut -d: -f1)
[ -n "$line" ] || die "payload not found: the file is incomplete"
have=$(tail -n +"$((line + 1))" "$SELF" | sha256sum | cut -d' ' -f1)
[ "$have" = "$PAYLOAD_SHA" ] || die "the file is damaged (checksum mismatch): download it again"

if [ "$mode" = extract ]; then
    install -d -m 0755 "$DEST"
    tail -n +"$((line + 1))" "$SELF" | tar xz -C "$DEST"
    echo "unpacked in $DEST"
    exit 0
fi

command -v rpm >/dev/null 2>&1 && rpm -q wazuh-dashboard >/dev/null 2>&1 || die "wazuh-dashboard is not installed on this host"
W=$(mktemp -d /opt/wazuh-custom-run.XXXXXX)
cleanup() { case "$W" in /opt/wazuh-custom-run.*) rm -rf -- "$W" ;; esac; }
trap cleanup EXIT
tail -n +"$((line + 1))" "$SELF" | tar xz -C "$W"
D=$(find "$W" -mindepth 1 -maxdepth 1 -type d | head -1)
[ -f "$D/install-all.sh" ] || die "the content is not what was expected"

if [ "$mode" = check ]; then
    rc=0
    /usr/local/sbin/ciscat-dashboard-plugin-reapply.sh --check || rc=1
    bash "$D/install-wazuh-custom-tabs.sh" --check || rc=1
    exit $rc
fi
bash "$D/install-all.sh" $RESTARTARG
exit $?
__PAYLOAD_BELOW__
