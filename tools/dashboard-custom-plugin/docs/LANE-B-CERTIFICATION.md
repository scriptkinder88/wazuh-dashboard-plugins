# CIS-CAT chain: certification of lane B (real Wazuh manager and agents, simulated Assessor)

Date of the runs: 2026-12-29. Everything below was executed in a container bench (`e2e/lane-b/`), not on production machines.

## What is real and what is simulated

| Real | Simulated |
|---|---|
| Wazuh manager 4.14.7 (rpm), its API, wazuh-db, SCA storage, cluster-independent single node | CIS-CAT Pro Assessor: `e2e/lane-b/Assessor-CLI.sh` writes an ARF report whose outcomes are a pure function of host name and rule number |
| Wazuh agents 4.14.7: RHEL-family 7, 8, 9 (reporting as Red Hat Enterprise Linux) and Debian 11, 12, with their SCA module and Active Response | CIS benchmarks: synthetic XCCDF named like the CIS files, with generic titles (`e2e/lane-b/make_bench.py`) |
| CIS-CAT bridge 2.3.1: master setup, fleet (assign, apply, trigger), scheduler (cron), signed manifests, agent bootstrap and refresh scripts, SCA policy generation | CIS-CAT licence: a placeholder file |
| Dashboard 4.14.7 with the "Advanced tools" app, talking to the real manager API and to an OpenSearch indexer with the official Wazuh alerts index template | Filebeat: a small shipper (`alert-shipper.py`) sends `alerts.json` to the indexer |

Not covered: the licensed Assessor and the official CIS benchmark content, Windows hosts (the Windows agent scripts are covered only by the bridge's own unit tests), a multi-node cluster, SELinux enforcing, Satellite.

## Results (expected values computed independently, `e2e/lane-b/verify.py`)

1. Master setup on a real 4.14.7 manager: `RESULT: OK`.
2. Agents registered through the real API; the manager reports their OS as Red Hat Enterprise Linux 7.9, 8.10, 9.4 and Debian GNU/Linux 11, 12.
3. `assign --apply`: groups created, agents placed in the group of their benchmark; manifests signed; the agents verified the signature, pinned the master key, installed 10 files each.
4. First assessment on all five agents: results file and manager SCA numbers (passed, failed, score) equal the independent expectation for every agent.
5. Exclusions made from the app (two controls on RHEL 9, scope OS): saved, published, the tailored profile deselects them, the agent assessed 65 instead of 67 controls, passed 43 instead of 45; the other four agents unchanged.
6. The CIS-CAT report PDF generated from the app for the five agents: three agents equal the expectation; the two differences are explained below.
7. "Run now" from the app (all OS): request written to `ciscat-requests` in the contract format, picked up by the scheduler within the minute, state `ok`, 5 agents sent, a new report on each of the 5 agents.
8. A "once" schedule created from the app (date and time): stored in `ciscat-schedule`, run by the scheduler at the chosen minute, state `ok`, 5 agents sent, a new report on each agent.
9. Final build installed from the app-only paste blocks (`RESULT: OK`, no dashboard restart by the installer), dashboard restarted by hand, CIS-CAT PDF regenerated: rhel7, rhel8, deb11, deb12 equal the expectation; rhel9 (after the exclusion) is marked not verified, score withheld.

## Findings (bench and product)

| # | Finding | Where | State |
|---|---|---|---|
| 1 | A benchmark shown as inactive could not be activated by choosing its default group (the change was seen as "no change") | app | fixed, regression test added |
| 2 | In Wazuh 4.x alerts the check events carry only the policy name, not its id: the "CIS-CAT results only" filter dropped every check | app (new feature) | fixed, test added |
| 3 | On Wazuh 5.x (no lists) the bridge policies were not recognised by name | app | fixed: recognised by TAILORED / CIS-CAT in the name or id |
| 4 | The bridge master setup refuses any Wazuh other than 4.14.7 | bridge | open: a new install on 4.14.10 or later is refused |
| 5 | A control the Assessor reports as `notapplicable` counts as failed in SCA (the policy accepts only `:pass`) | bridge | open, design decision |
| 6 | On a new agent the first bootstrap installs the refresh script after `execd` has checked for it: the agent must be restarted before the first assessment | bridge / Wazuh | open |
| 7 | PDF score of 41 passed / 16 failed showed 72% (rounded) while the Wazuh console shows 71% (truncated) | app | fixed: the app truncates like Wazuh; re-checked, all five rows equal the console |
| 8 | After an exclusion the alerts of the removed checks stay in the index, so the report reconstructs 57 controls against a latest scan of 55: it marks the agent not verified and withholds the score | app / data | by design, documented |
| 9 | Without the official index template the alerts fields are `text` and the report fails with an OpenSearch aggregation error | bench | not a product defect: the real Wazuh template defines these as keyword |
| 10 | The app saved the exclusions list, then the master rewrote it, so a second "Save and apply" in the same session is refused until the page is reloaded | app | by design (conflict protection), worth a friendlier message |
