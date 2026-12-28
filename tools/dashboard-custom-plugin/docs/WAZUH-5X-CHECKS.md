# Wazuh 5.x compatibility checks

Status of the static checks done against Wazuh 5.0.x. Everything here is
verified from published sources; nothing was run against a live 5.0 manager
yet (see "Not verified").

## Sources

- Manager API specification at tag `v5.0.0` (`api/api/spec/spec.yaml`):
  100 operations on 76 paths. Parsed path by path.
- Upstream issue wazuh/wazuh#41274: the tags Manager, Rootcheck, SCA, Syscheck,
  Syscollector and Tasks are declared in the 5.0 spec but have no endpoint left.
- Plugin 5.0.1 (`plugins/main/common/api-info/endpoints.json`, 99 endpoints
  against 175 in 4.14.10): same picture.

## Manager API: what the app uses

| Call used by the app | 4.14.x | 5.0.x |
| --- | --- | --- |
| `GET/POST/DELETE /groups`, `GET /agents` | yes | yes |
| `PUT /agents/{id}/group/{group}` | yes | yes |
| `GET/PUT /groups/{group}/configuration` (agent.conf) | yes | yes |
| `GET /groups/{group}/files/{file}` | yes | yes |
| `GET/PUT/DELETE /lists/files/{name}` (CIS-CAT state in CDB lists) | yes | **removed** |
| `PUT /active-response` (CIS-CAT trigger) | yes | **removed** |
| `GET /syscheck/{id}`, `/syscheck/{id}/last_scan` (FIM) | yes | **removed** |
| `GET /agents/{id}/config/syscheck/syscheck` | yes | **not present** |
| `GET /sca/{id}`, `/sca/{id}/checks/{policy}` | yes | **removed** |
| `POST /security/user/authenticate` | yes | yes (GET removed; plugin already uses POST) |

## Consequences

- The CIS-CAT management tab (exclusions, schedule, status, run now) cannot work
  on 5.x as it is: both its state store (CDB lists) and its trigger
  (`PUT /active-response`) are gone. The manager-side bridge scripts need a 5.x
  port as well (manager layout changes to `/var/wazuh-manager`).
- The FIM rules tab loses its status reads (`/syscheck`); the group and
  agent.conf operations keep working. Status must come from the indexer
  (`wazuh-states-fim-files`, `wazuh-states-fim-registry-keys`).
- SCA data now lives in the indexer (`wazuh-states-sca`). Plugin 5.0.1 has an SCA
  inventory under `overview/sca`, so the in-page customisations (CIS column,
  checks table) do have a host, but on a different data model: the 4.x patch does
  not apply and must be rewritten for indexer documents.
- The 4.x patch does not apply to 5.0.1: the agent SCA/FIM page folders and the
  server-side reporting backend (`controllers/wazuh-reporting`, `lib/reporting`,
  `pdfmake`) are not there.

## Not verified

- How a 5.x manager triggers Active Response on agents (the 5.0 docs move its
  configuration to a dashboard page; the mechanism is not documented in the
  sources read).
- Where the replacement for CDB-list state storage should live.
- Compilation of the app against platform 3.6 (Node 22.22): requires the
  platform bootstrap, pending free disk space.
