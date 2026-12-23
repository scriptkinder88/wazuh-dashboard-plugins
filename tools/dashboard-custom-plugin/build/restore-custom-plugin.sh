#!/bin/bash
# Builds the customised "wazuh" dashboard plugin for a Wazuh 4.x version, ready to publish.
#   restore-custom-plugin.sh <tag, e.g. v4.14.13> --patch custom.patch --base-tag v4.14.10 [--workdir DIR] [--app DIR]
# What it does: takes the upstream source of that tag, puts the custom changes on top (patch made against
# --base-tag), compiles the STANDARD and the CUSTOM plugin with the platform's own build, and writes in
# <workdir>/out/<version>/ the three files to publish in the repository the dashboards read from:
#   wazuh-<version>.zip   wazuh-<version>.zip.sha256   stock-<version>.sha256
# With --app DIR (source of the Advanced tools app) it also writes wazuhCustomTabs.zip (any-version manifest).
# Needs a Linux host, NOT root: git, node as the platform's .nvmrc says, yarn 1, python3, zip/unzip,
# 14 GB RAM, 25 GB disk, access to github.com, the npm registry and nodejs.org. About 25 minutes the first time.
# Stops (exit 2) when the patch needs a person: it lists the files. Nothing is pushed anywhere.
set -eu
TAG=${1:?upstream tag, e.g. v4.14.13}; shift
PATCH=; BASE=; W="$HOME/ciscat-plugin-build"; APP=
while [ $# -gt 0 ]; do case "$1" in --patch) PATCH=$2; shift 2;; --base-tag) BASE=$2; shift 2;; --workdir) W=$2; shift 2;; --app) APP=$2; shift 2;; *) echo "unknown option $1" >&2; exit 1;; esac; done
[ -s "$PATCH" ] && [ -n "$BASE" ] || { echo "--patch FILE and --base-tag TAG are required" >&2; exit 1; }
[ "$(id -u)" != 0 ] || { echo "the platform build refuses to run as root: use a normal user" >&2; exit 1; }
case "$TAG" in v4.[0-9]*.[0-9]*) ;; *) echo "only v4.x.y tags" >&2; exit 1 ;; esac
VER=${TAG#v}; HERE=$(cd "$(dirname "$0")" && pwd); PATCH=$(readlink -f "$PATCH"); [ -z "$APP" ] || APP=$(readlink -f "$APP")
UP=https://github.com/wazuh/wazuh-dashboard-plugins; PLAT=https://github.com/wazuh/wazuh-dashboard
for c in git node yarn python3 zip unzip curl; do command -v $c >/dev/null || { echo "missing: $c" >&2; exit 1; }; done
mem=$(awk '/MemTotal/ {printf "%d", $2/1048576}' /proc/meminfo); [ "$mem" -ge 14 ] || echo "warning: ${mem} GB RAM, 14 GB advised" >&2
mkdir -p "$W" && cd "$W"; OUT="$W/out/$VER"; mkdir -p "$OUT"
log() { echo "[$(date +%H:%M:%S)] $*"; }

# 1. source of the plugins: the tag plus the base tag the patch was made on (a bare cache, shallow)
[ -d src.git ] || git init -q --bare src.git
for t in "$TAG" "$BASE"; do git -C src.git rev-parse -q --verify "refs/tags/$t" >/dev/null ||
    git -C src.git fetch -q --depth 1 "$UP" "refs/tags/$t:refs/tags/$t" --no-tags || { echo "cannot fetch $t" >&2; exit 1; }; done
rm -rf stock custom; git -C src.git worktree prune; git -C src.git branch -D "custom/$TAG" >/dev/null 2>&1 || true
git -C src.git worktree add -q --detach "$W/stock" "$TAG"
git -C src.git worktree add -q --detach "$W/custom" "$TAG"
log "custom changes on $TAG"
( cd custom && GIT_AUTHOR_NAME=build GIT_AUTHOR_EMAIL=build@localhost "$HERE/make-custom-branch.sh" "$TAG" "$PATCH" "$UP" ) || {
    rc=$?; [ $rc -eq 2 ] && echo "the patch needs a person for $TAG (see the files above)" >&2 || echo "could not prepare the custom source (see above)" >&2; exit $rc; }

# 2. the platform at the same tag, prepared once and reused
if [ ! -f "osd-$VER/.prepared" ]; then
    log "platform $VER: download and bootstrap (about 12 minutes)"
    rm -rf "osd-$VER"; git clone -q --depth 1 --branch "$TAG" "$PLAT" "osd-$VER"
    # the platform's build only runs with the Node line it was made for (4.14.10 -> 18, 4.14.12 -> 22)
    want=$(tr -d 'v \n' < "osd-$VER/.nvmrc" 2>/dev/null || true)
    if [ -n "$want" ] && [ "$(node -p 'process.versions.node.split(".")[0]')" != "${want%%.*}" ]; then
        echo "$TAG needs Node ${want%%.*} (its .nvmrc says $want), this machine has Node $(node -v): put that Node first in PATH and run again" >&2
        rm -rf "osd-$VER"; exit 1
    fi
    # the standard plugins go in before the bootstrap, so that their dependencies are installed with it
    for p in main wazuh-core wazuh-check-updates; do cp -a "$W/stock/plugins/$p" "osd-$VER/plugins/$p"; done
    ( cd "osd-$VER" && for d in packages/* src/dev/* src/plugins/*; do [ -f "$d/package.json" ] && [ ! -f "$d/yarn.lock" ] && : > "$d/yarn.lock"; done
      export PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 CYPRESS_INSTALL_BINARY=0 PUPPETEER_SKIP_DOWNLOAD=1
      yarn osd bootstrap --single-version=ignore > "$W/bootstrap-$VER.log" 2>&1 ) || { echo "bootstrap failed, see $W/bootstrap-$VER.log" >&2; exit 1; }
    touch "osd-$VER/.prepared"
fi
OSDV=$(node -p "require('$W/osd-$VER/package.json').version")

build() {   # <plugin source folder> <zip name>
    for p in main wazuh-core wazuh-check-updates; do   # new sources, the installed dependencies stay
        d="osd-$VER/plugins/$p"; rm -rf "$W/nm.$p"; [ -d "$d/node_modules" ] && mv "$d/node_modules" "$W/nm.$p"
        rm -rf "$d" "$W/nm.$p.keep"; cp -a "$1/plugins/$p" "$d"; rm -rf "$d/.git" "$d/node_modules"
        [ -d "$W/nm.$p" ] && mv "$W/nm.$p" "$d/node_modules"
    done
    rm -rf "osd-$VER/plugins/main/build" "osd-$VER/plugins/main/target"
    ( cd "osd-$VER/plugins/main" && OPENSEARCH_DASHBOARDS_VERSION=$OSDV NODE_OPTIONS=--max-old-space-size=8192 yarn build > "$W/build-$(basename "$2" .zip).log" 2>&1 ) || { echo "build failed, see $W/build-$(basename "$2" .zip).log" >&2; exit 1; }
    cp "osd-$VER/plugins/main/build/wazuh-$OSDV.zip" "$2"
}
log "standard plugin $VER"; build "$W/stock" "$W/stock-$VER.zip"
log "custom plugin $VER";   build "$W/custom" "$OUT/wazuh-$VER.zip"
if [ -n "$APP" ]; then
    log "Advanced tools app"
    rm -rf "osd-$VER/plugins/wazuh-custom-tabs"; cp -a "$APP" "osd-$VER/plugins/wazuh-custom-tabs"
    ( cd "osd-$VER/plugins/wazuh-custom-tabs" && OPENSEARCH_DASHBOARDS_VERSION=$OSDV yarn build > "$W/build-app.log" 2>&1 ) || { echo "app build failed, see $W/build-app.log" >&2; exit 1; }
    rm -rf "$W/app-x" && mkdir "$W/app-x" && unzip -q "osd-$VER/plugins/wazuh-custom-tabs/build/wazuhCustomTabs-$OSDV.zip" -d "$W/app-x"
    python3 - "$W/app-x/opensearch-dashboards/wazuhCustomTabs/opensearch_dashboards.json" <<'PY'
import json,sys; p=sys.argv[1]; d=json.load(open(p)); d['opensearchDashboardsVersion']='opensearchDashboards'; json.dump(d,open(p,'w'),indent=2)
PY
    ( cd "$W/app-x" && rm -f "$OUT/wazuhCustomTabs.zip" && zip -qr "$OUT/wazuhCustomTabs.zip" opensearch-dashboards )
fi

# 3. what to publish
rm -rf "$W/stock-x" && mkdir "$W/stock-x" && unzip -q "$W/stock-$VER.zip" -d "$W/stock-x"
"$HERE/../dashboard-hook/ciscat-dashboard-plugin-fingerprint.sh" "$W/stock-x/opensearch-dashboards/wazuh" "$VER" > "$OUT/stock-$VER.sha256" 2>/dev/null ||
    "$HERE/ciscat-dashboard-plugin-fingerprint.sh" "$W/stock-x/opensearch-dashboards/wazuh" "$VER" > "$OUT/stock-$VER.sha256"
( cd "$OUT" && sha256sum "wazuh-$VER.zip" > "wazuh-$VER.zip.sha256" )
unzip -p "$OUT/wazuh-$VER.zip" 'opensearch-dashboards/wazuh/package.json' | sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' | head -1 | grep -qx "$VER" || { echo "the built zip is not $VER" >&2; exit 1; }
log "done. Publish these files in the repository:"; ls -la "$OUT" | sed 's/^/   /'
