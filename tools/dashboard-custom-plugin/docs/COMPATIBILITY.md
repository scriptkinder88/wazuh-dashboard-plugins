# Compatibility of the "Advanced tools" app and of the in-page plugin

Generated from the logs of the test bench (`e2e/compat/collect.py`), then completed with the notes below.
Date of the runs: 2026-12-28/29.

## What was tested, and how

* **Platform:** the real `wazuh-dashboard` packages of every release from 4.9.1 to 4.14.12 (OpenSearch Dashboards 2.13.0 to 2.19.7), installed
  with `rpm` in an Oracle Linux 9 container with systemd and the real service. The indexer is a real OpenSearch 2.19.4 holding SCA alerts, SCA
  states and FIM states; the Wazuh Server API and the manager's lists are a stand-in (`e2e/manager.py`) with CIS-CAT fixtures. **Not** a real Wazuh
  manager, and SELinux was not enforcing in this bench.
* **Per release:** clean install, the app installer (`RESULT: OK` required, the bundle must be the one under test, the dashboard must list the
  plugin), then
  1. the UI suite (`e2e/fulltest.js`, 79 checks): every tab and sub-tab, the flows (exclusions add, overwrite, remove, second benchmark, target
     group per OS, group scope, schedule and run-now flyouts, FIM rule add/test/review/remove per group, SCA viewer, SCA report and CIS-CAT report
     by group, agent groups add/remove), PDF downloads, light and dark theme, 1400 px and 800 px wide, no sideways scrolling, no page error, no
     failed call;
  2. saved data recalled after a dashboard restart in a new browser (`seed-recall.js`), plus an overwrite;
  3. an inventory of every control of every view and a click on each harmless button (`inventory.js`);
  4. content checks (`content.js`): every figure and row shown (SCA report and CIS-CAT report PDFs, SCA viewer rows, coverage headline, exclusion
     figures and rules, exclusion register PDF, FIM table, agent table) is compared with a value computed from the source data. Run twice: with the
     SCA states index (what the app reads on Wazuh 5.x) and with only the alerts (what it reads on Wazuh 4.x).
* **Graphics:** the automated layout checks above, plus a pixel comparison of every screenshot with the 4.14.12 baseline (below), plus a visual
  review of the ones that differ.
* **Upgrades:** a package upgrade (`rpm -U`, what dnf does) over a running setup with data saved through the UI; the app folder is not part of
  the package and stays. After every hop: right package installed, app folder and bundle present, plugin loaded by the dashboard, saved data
  recalled, an overwrite works, inventory of controls identical to the previous step (nothing lost), screenshots compared with the previous step;
  content checks at the last hop and whenever the platform version changes.

## Results per release

# Compatibility of the Advanced tools app (generated from the test logs)

Every row: clean install of the stock wazuh-dashboard package, the app installer, the full UI suite, then a saved-data recall after a dashboard restart, an inventory of every control (with a click on each harmless one) and the content checks.

| Wazuh dashboard | OSD platform | installer | suite (screens, flows) | save+recall after restart | controls inventory | content checks (5.x data / 4.x data) | result |
|---|---|---|---|---|---|---|---|
| 4.9.0 | - | - | - | - | - | - | not downloadable (HTTP 403): not tested |
| 4.9.1 | 2.13.0 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.9.2 | 2.13.0 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.10.0 | 2.16.0 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.10.1 | 2.16.0 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.10.2 | 2.16.0 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.10.3 | 2.16.0 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.10.4 | 2.19.5 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.10.5 | 2.19.6 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.10.6 | 2.19.7 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.11.0 | 2.16.0 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.11.1 | 2.16.0 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.11.2 | 2.16.0 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.12.0 | 2.19.1 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.13.0 | 2.19.2 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.13.1 | 2.19.2 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.14.0 | 2.19.3 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.14.1 | 2.19.3 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.14.2 | 2.19.4 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.14.3 | 2.19.4 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.14.4 | 2.19.4 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.14.5 | 2.19.5 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.14.6 | 2.19.5 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.14.7 | 2.19.5 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.14.8 | 2.19.6 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.14.9 | 2.19.6 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.14.10 | 2.19.6 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.14.11 | 2.19.7 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |
| 4.14.12 | 2.19.7 | OK | 79/79 | 5/5 | 221 controls, 47 clicks, 0 problems | 26/26 / 21/21 | ok |

## Upgrades (package upgrade over a running setup, app folder kept)

| path | hops | recall 5/5 after the hop | problems | state |
|---|---|---|---|---|
| 4.10.0 -> 4.13.0-n2 | 1 | 1/1 | 0 | complete |
| 4.10.0 -> 4.14.12-n2 | 1 | 1/1 | 0 | complete |
| 4.10.6 -> 4.13.1-n2 | 1 | 1/1 | 0 | complete |
| 4.11.0 -> 4.14.12-n2 | 1 | 1/1 | 0 | complete |
| 4.11.2 -> 4.12.0-n2 | 1 | 1/1 | 0 | complete |
| 4.11.2 -> 4.14.0-n2 | 1 | 1/1 | 0 | complete |
| 4.12.0 -> 4.14.12-n16 | 15 | 15/15 | 0 | complete |
| 4.12.0 -> 4.14.12-n2 | 1 | 1/1 | 0 | complete |
| 4.13.0 -> 4.14.12-n2 | 1 | 1/1 | 0 | complete |
| 4.9.1 -> 4.10.6-n2 | 1 | 1/1 | 0 | complete |
| 4.9.1 -> 4.11.2 | 11 | 11/11 | 0 | complete |
| 4.9.1 -> 4.12.0-n2 | 1 | 1/1 | 0 | complete |
| 4.9.2 -> 4.11.2-n2 | 1 | 1/1 | 0 | complete |
| 4.9.2 -> 4.14.12-n2 | 1 | 1/1 | 0 | complete |

## Customised "wazuh" plugin (in-page build restored by the dnf hook), one build per patch line and the 4.14.10-12 releases

| release | hook applied the exact build | custom code in the page bundle | in-page routes (exclusion register PDF, SCA PDF, unreadable agent refused, 501 agents refused) | app smoke test next to it |
|---|---|---|---|---|
| 4.9.2 | yes | yes | 200 200 400 400 | 10/10 |
| 4.10.6 | yes | yes | 200 200 400 400 | 10/10 |
| 4.11.2 | yes | yes | 200 200 400 400 | 10/10 |
| 4.12.0 | yes | yes | 200 200 400 400 | 10/10 |
| 4.13.1 | yes | yes | 200 200 400 400 | 10/10 |
| 4.14.0 | yes | yes | 200 200 400 400 | 10/10 |
| 4.14.10 | yes | yes | 200 200 400 400 | 10/10 |
| 4.14.11 | yes | yes | 200 200 400 400 | 10/10 |
| 4.14.12 | yes | yes | 200 200 400 400 | 10/10 |


## Screenshot comparison with the 4.14.12 baseline

| release | screenshots compared with 4.14.12 | differing by more than 1.5% | missing |
|---|---|---|---|
| 4.9.1 | 55 | 13 | 0 |
| 4.9.2 | 55 | 12 | 0 |
| 4.10.0 | 55 | 1 | 0 |
| 4.10.1 | 55 | 2 | 0 |
| 4.10.2 | 55 | 3 | 0 |
| 4.10.3 | 55 | 1 | 0 |
| 4.10.4 | 55 | 2 | 0 |
| 4.10.5 | 55 | 1 | 0 |
| 4.10.6 | 55 | 1 | 0 |
| 4.11.0 | 55 | 1 | 0 |
| 4.11.1 | 55 | 1 | 0 |
| 4.11.2 | 55 | 2 | 0 |
| 4.12.0 | 55 | 1 | 0 |
| 4.13.0 | 55 | 1 | 0 |
| 4.13.1 | 55 | 1 | 0 |
| 4.14.0 | 55 | 0 | 0 |
| 4.14.1 | 55 | 0 | 0 |
| 4.14.2 | 55 | 0 | 0 |
| 4.14.3 | 55 | 0 | 0 |
| 4.14.4 | 55 | 0 | 0 |
| 4.14.5 | 55 | 1 | 0 |
| 4.14.6 | 55 | 0 | 0 |
| 4.14.7 | 55 | 1 | 0 |
| 4.14.8 | 55 | 0 | 0 |
| 4.14.9 | 55 | 0 | 0 |
| 4.14.10 | 55 | 0 | 0 |
| 4.14.11 | 55 | 1 | 0 |

What the differences are: the 4.9.x releases (platform 2.13) differ on 12-13 screens, mostly because the toolbar of the exclusions page wraps its last
button (`Apply`) onto a second line with that platform's fonts, and because of a different scroll position when the screenshot was taken; nothing is
cut off or overlapping. The isolated differences on 4.10 to 4.14 (one to three screens per release) are screens that print the version in the group name used by the test
(the group modals and the result of adding agents to a group) or a time (the FIM change plan). Apart from those, the 4.14.x releases are identical to
the baseline.

## Limits

* **4.9.0:** its package is not downloadable from the Wazuh repository (HTTP 403), so it was not tested. 4.9.1 and 4.9.2 share its platform.
* **Wazuh 5.x:** not tested against a real 5.x manager or dashboard. The SCA and FIM parts were tested against indices shaped like the 5.x states
  indices. The CIS-CAT management tab (lists, active response) has no 5.x equivalent yet; see `docs/WAZUH-5X-CHECKS.md`.
* **In-page plugin:** built and restored by the dnf hook for one release per patch line (4.9.2, 4.10.6, 4.11.2, 4.12.0, 4.13.1, 4.14.0, 4.14.10,
  4.14.11, 4.14.12). The other releases take the patch of their line, which applies without help and passes the TypeScript parse check
  (`build/verify-custom-tree.js`), but they were not built and run one by one.
* The bench is a container on a single machine: no Satellite, no real dnf transaction, no real SELinux enforcement, no real browser other than
  the headless Chromium of Playwright.
