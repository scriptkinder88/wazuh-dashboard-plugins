#!/bin/bash
# Re-creates the custom changes (tabs AND the changes to the standard pages) on a Wazuh version:
# upstream tag + our patch -> branch custom/<tag>.
#   make-custom-branch.sh <upstream tag, e.g. v4.14.12> <patch file> [upstream url]
# Handles what repeats from release to release, without anyone looking:
#   - test files of the patch that do not exist in that version are left out (reported);
#   - a conflict made only of `import` lines (both sides add imports in the same place) keeps both.
# Anything else stops with exit 2 and the list of files: that one needs a person.
# Exit 0 = branch created and committed, 2 = needs a person, 1 = other error. Nothing is pushed.
set -u
TAG=${1:?tag}; PATCH=${2:?patch}; UP=${3:-https://github.com/wazuh/wazuh-dashboard-plugins}
case "$TAG" in v4.[0-9]*.[0-9]*) ;; *) echo "only 4.x tags (vX.Y.Z): $TAG" >&2; exit 1 ;; esac
[ -s "$PATCH" ] || { echo "empty or missing patch: $PATCH" >&2; exit 1; }
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null ||
    git fetch -q "$UP" "refs/tags/$TAG:refs/tags/$TAG" --no-tags || { echo "cannot fetch $TAG" >&2; exit 1; }
B=custom/$TAG
git rev-parse -q --verify "refs/heads/$B" >/dev/null && { echo "$B already exists" >&2; exit 1; }
git switch -q -c "$B" "$TAG" || exit 1

NOTE=""
if ! out=$(git apply --3way --index "$PATCH" 2>&1); then
    if echo "$out" | grep -q "does not exist in index" && ! echo "$out" | grep "error:" | grep -vq "\.test\."; then
        git reset -q --hard "$TAG"
        out=$(git apply --3way --index --exclude='*.test.*' "$PATCH" 2>&1) ; rc=$?
        NOTE="test files that do not exist in $TAG were left out"
        [ $rc -ne 0 ] && echo "$out" | grep -q "error:" && { echo "$out" | grep "error:" >&2; exit 2; }
    fi
fi

# conflicts: keep both sides only when each side is nothing but import statements
python3 - <<'PY'
import re, subprocess, sys
files = subprocess.run(['git','diff','--name-only','--diff-filter=U'],capture_output=True,text=True).stdout.split()
imp = re.compile(r'\A(?:\s*(?://[^\n]*\n)*\s*import\b[^;]*;)+\s*\Z')
left = []
for f in files:
    s = open(f).read(); ok = True
    def fix(m):
        global ok
        a, b = m.group(1), m.group(2)
        if imp.match(a) and imp.match(b): return a + b
        ok = False; return m.group(0)
    new = re.sub(r'<<<<<<< [^\n]*\n(.*?)=======\n(.*?)>>>>>>> [^\n]*\n', fix, s, flags=re.S)
    if ok:
        open(f,'w').write(new); subprocess.run(['git','add',f],check=True); print('auto-resolved (imports only): '+f)
    else:
        left.append(f)
if left:
    print('NEEDS A PERSON:', *left, file=sys.stderr); sys.exit(2)
PY
rc=$?; [ $rc -ne 0 ] && exit 2
git diff --name-only --diff-filter=U | grep -q . && { echo "unresolved conflicts remain" >&2; exit 2; }
git -c user.name="${GIT_AUTHOR_NAME:-ciscat-bot}" -c user.email="${GIT_AUTHOR_EMAIL:-ciscat-bot@localhost}" \
    commit -q -s -m "Add the custom dashboard changes to $TAG" || exit 1
echo "$B created from $TAG ($(git diff --shortstat "$TAG" HEAD))${NOTE:+ — $NOTE}"
