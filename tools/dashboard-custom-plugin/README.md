# Dashboard custom plugin: keep the customised screens across Wazuh 4.x updates

Wazuh dashboard updates replace the `wazuh` plugin with the standard one, which removes the custom
screens (FIM "Manage" tab, SCA "CIS-CAT" tab, multi-server reports, groups, configuration, theme).
This folder keeps them across `dnf update wazuh-dashboard` without downloading anything at update time.

Two parts:

| Part | What it is | Survives an update |
| --- | --- | --- |
| Custom plugin `wazuh` | the standard plugin plus the custom changes (`build/custom.patch`), built per Wazuh version | put back by a dnf post-transaction hook |
| App `wazuhCustomTabs` ("Advanced tools" menu) | CIS-CAT management (exclusions, schedule, status, coverage trend), FIM rules and an SCA checks viewer (CIS column), agent group editing (add or remove agents, creating a group by typing its name), long titles that wrap (the customised plugin's card-title rule), light and dark theme the multi-server SCA PDF report and the CIS-CAT exclusion register PDF (reads the manager API / alerts index on 4.x and the indexer on 5.x), as a separate plugin with a small read-only server part | yes, no package owns it |

## Install on the dashboard server (one command, root)

Take a release folder (`releases/<version>/`, one per Wazuh version) together with the three
installer scripts, then:

```bash
bash install-all.sh        # reads the builds from ./builds/<version>/ (bundle) or ./releases/<version>/ (this folder)
```

`docs/INSTALL.txt` has the step-by-step form. The bundle layout expected by `install-all.sh`:

```
bundle/
  install-all.sh  install-offline.sh  install-wazuh-custom-tabs.sh
  builds/<version>/wazuh-<version>.zip  wazuh-<version>.zip.sha256  stock-<version>.sha256
```

(`releases/` of this folder is that `builds/` folder.)

## One file for the server

```bash
bash make-selfextracting.sh wazuh-dashboard-custom.sh 4.14.10 4.14.11 4.14.12   # on any host with this folder
bash wazuh-dashboard-custom.sh            # on the dashboard server, as root: install or update
bash wazuh-dashboard-custom.sh --check    # verify only
bash wazuh-dashboard-custom.sh --restart  # install and also restart the dashboard (by default it is NOT restarted)
```

The file holds the installers, the app and the builds of the given versions, checks its own SHA-256, unpacks
into a private folder under `/opt` (never a home folder) and removes it at the end.

The installers do not restart the dashboard unless asked (`--restart`): restart it by hand with
`systemctl restart wazuh-dashboard`. `ciscat-dashboard-plugin-reapply.sh --check` prints `restart needed: YES`
while the running service still has the old pages. The hook run by dnf after an update keeps restarting the
service (`RESTART=yes`); put `RESTART=no` in `/etc/ciscat-dashboard-plugin.conf` to make that manual too.

## What happens on every update

`install-offline.sh` installs `hook/ciscat-dashboard-plugin-reapply.sh` and a dnf
`post-transaction-actions` entry (`wazuh-dashboard:in:<hook>`). After wazuh-dashboard is installed,
upgraded, downgraded or reinstalled the hook:

1. exact: a build for the installed version is in `/opt/ciscat/dashboard-plugins/<version>/` ->
   installed with the platform's own plugin tool, as the dashboard user, from a verified copy;
2. compat: no build for it -> the newest older build of the same x.y line is used, its version label
   rewritten. The standard plugin dnf just installed is first compared with the fingerprint
   (`stock.sha256`, made by `hook/ciscat-dashboard-plugin-fingerprint.sh`) and the differences are
   logged. `COMPAT=warn` (default) applies anyway, `strict` only when no code file differs, `off` never;
3. on any failure the standard plugin is restored. The hook never fails the package update.

Settings: `/etc/ciscat-dashboard-plugin.conf` (`COMPAT`, `STORE`, `MARKER`, `DASH_DIR`, `DASH_USER`,
`SERVICE`). Log: `/var/log/ciscat-dashboard-plugin.log`. Check: `ciscat-dashboard-plugin-reapply.sh --check`.
Files are relabelled with `restorecon` where SELinux is present. `dnf remove wazuh-dashboard` deletes
the plugin folders (package behaviour); installing the package again restores the plugin through the hook,
the app is restored by running `install-wazuh-custom-tabs.sh`.

## Building the plugin for a new Wazuh version

On a Linux build host that is not root (about 25 minutes, 14 GB RAM, 25 GB disk), with the Node line the
platform asks for (`.nvmrc` of `wazuh/wazuh-dashboard` at that tag; 4.14.10 needs 18, 4.14.12 needs 22):

```bash
build/restore-custom-plugin.sh v4.14.13 --patch build/custom.patch --base-tag v4.14.7 \
    --workdir /path/work --app app/wazuh-custom-tabs
```

It takes the upstream tag, applies the custom patch (`build/make-custom-branch.sh`, exit 2 when a person
must resolve a conflict), builds the standard and the custom plugin with the platform's own build and
writes `out/<version>/wazuh-<version>.zip`, `.zip.sha256`, `stock-<version>.sha256`.
`build/patch-for.sh <tag>` prints the patch and the tag it was made on for any 4.9.0 - 4.14.x tag; pass them
to `restore-custom-plugin.sh` with `--patch` and `--base-tag`.

| Tags | Patch | Made on |
| --- | --- | --- |
| 4.14.6 - 4.14.12 | `build/custom.patch` | 4.14.7 |
| 4.14.0 - 4.14.5 | `build/patches/custom-4.14.0.patch` | 4.14.0 |
| 4.13.0, 4.13.1 | `build/patches/custom-4.13.patch` | 4.13.1 |
| 4.12.0 | `build/patches/custom-4.12.patch` | 4.12.0 |
| 4.10.0 - 4.10.5, 4.11.0 - 4.11.2 | `build/patches/custom-4.11.patch` | 4.11.2 |
| 4.10.6 | `build/patches/custom-4.10.patch` | 4.10.6 |
| 4.9.1, 4.9.2 | `build/patches/custom-4.9.patch` | 4.9.2 |
| 4.9.0 | `build/patches/custom-4.9.0.patch` | 4.9.0 |

Every tag from 4.9.0 to 4.14.12 takes its patch without help. A clean apply is not proof that the result is
sound (a clean 3-way merge can still declare a variable twice, or put a block in the wrong place, and the
patches of the older lines had both defects), so each result is also parsed with the TypeScript compiler:
`node build/verify-custom-tree.js <worktree> <tag>` reports syntax errors and duplicate declarations in the
files the patch changed. Where a line already has natively what the 4.14 patch adds (the `task:status`
permission of the upgrade panel, before 4.14.6), that part is left out of the patch of that line.

Built and run, one per patch line: 4.9.2, 4.10.6, 4.11.2, 4.12.0, 4.13.1, 4.14.0, 4.14.10, 4.14.11 and 4.14.12. The other releases take
the patch of their line (applied and checked as above) but were not built one by one. Results of every test run, release by release and
upgrade by upgrade: [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).

## Tests

* `e2e/`: a stand-in manager (`manager.py`) that stores the CIS-CAT lists as files and answers the Wazuh
  API calls the dashboard and the bridge scheduler make, plus Playwright scripts (`e2e/gui/`) that click
  through every tab and button of the app and read what each button wrote.
  Flow checked: button -> list file on the manager -> `ciscat-scheduler.py` -> `ciscat-fleet.py` ->
  active-response orders to the agents (800 agents: 784 active reached in 4 waves of 200).
* `app/wazuh-custom-tabs`: jest suites (`public/**/*.test.tsx`, `common/**/*.test.ts`).

Verified on real wazuh-dashboard 4.14.10 and 4.14.12 packages with the real service under systemd:
install, upgrade, reinstall, downgrade, and updates started by dnf-automatic, cron and at.
