# App and CIS-CAT bridge on older Wazuh 4.x managers (real manager, real agent, simulated Assessor)

Date of the runs: 2026-12-29. Bench: a fresh container per version (Oracle Linux 9 with systemd), the real `wazuh-manager`
and `wazuh-dashboard` rpm of that version, an OpenSearch 2.19.4 behind the dashboard, one real Wazuh agent of the same
version on Red Hat Enterprise Linux 9.4 (reported OS), the simulated Assessor and synthetic benchmark of `e2e/lane-b/`,
the bridge 2.3.1 master package built with the 4.x guard (`Wazuh 4.x expected`).

| | 4.9.2 | 4.12.0 |
|---|---|---|
| manager / dashboard / agent | 4.9.2 / 4.9.2 (OpenSearch Dashboards 2.13.0) / 4.9.2 | 4.12.0 / 4.12.0 (OpenSearch Dashboards 2.19.1) / 4.12.0 |
| app installer (`install-wazuh-custom-tabs.sh`) | sha256 `29f1ac42...0379`, `RESULT: OK`, no dashboard restart by the installer | sha256 `cc7f0073...fcb2`, `RESULT: OK`, no dashboard restart by the installer |
| bridge master setup with the 4.x guard | `RESULT: OK` (`Wazuh manager 4.x`) | `RESULT: OK` |
| agent into its OS group, files published, signed manifest | yes (`assign --apply`, `apply`) | yes |
| first assessment, agent restarted once after the first bootstrap | yes | yes |
| "Run now" from the app | request processed by the scheduler, state `ok`, 1 agent sent, 0 failed, a new report on the agent | same |
| agent results file against the independent expectation | 67 expected, 67 found | 67 expected, 67 found |
| manager SCA (API `/sca/001`) against the expectation | pass 45, fail 12, score 78%: equal | pass 45, fail 12, score 78%: equal |
| app "SCA checks": policy and checks | one agent, one policy (`... TAILORED Level_1 Server (os-rhel9_v2_0_0)`), 57 checks on 3 pages, page 1 has 25 rows | same |
| app "SCA checks" against the manager API, control by control | 0 differences | 0 differences |
| app "CIS-CAT management" | Exclusions tab: OS list with the benchmark, 50 rules for RHEL 9; Schedule: empty list message; Status: run "Run now" with state `ok` and `rhel9_v2_0_0 ... base: 57` | same |
| tabs FIM rules, SCA report (PDF), Agent groups | open without an app error | same |

Differences between the two runs: the 4.9.2 run used the previous app installer (`29f1ac42...`); the 4.12.0 run used
the newer one (`cc7f0073...`), which differs only in the permission-denied message of refused API calls.

## What was not done

- No OpenSearch alert data and no PDF on these versions (covered on 4.14.7 and 4.14.10, see `LANE-B-CERTIFICATION.md`).
- Only RHEL 9 with one agent per version; exclusions, weekly and monthly schedules were not run on these versions.
- 4.9.2 and 4.12.0 only; the other 4.x releases were tested for the app (see `COMPATIBILITY.md`) but not for the bridge.

## Findings

| # | Finding | Where | State |
|---|---|---|---|
| 1 | The default `ossec.conf` that comes with a 4.14 agent has the syscollector tags `users`, `groups`, `services`, `browser_extensions`; agents 4.9.2 and 4.12.0 refuse to start with it (`No such tag 'users'`) | bench only: the agents were downgraded from a 4.14 image, a real 4.9 or 4.12 agent has its own default | not a product defect |
| 2 | The SCA module skips the bridge policy while the first results file is not there yet (`CIS-CAT Pro installed and assessment results present`); the manager shows the policy only after the next SCA scan (interval 12 h) or an agent restart | bridge / Wazuh, same on 4.14 | open, known |
| 3 | Page errors `TypeError ... 'split'` (4.9.2) and `Unauthorized` come from the stock `reportsDashboards` and security plugins on the login page, before login; none from the app | Wazuh dashboard | not an app defect |
