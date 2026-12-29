#!/bin/bash
# Starts the real Wazuh agents of lane B, one container per OS, in the network of the master container, registers them on
# the real manager through its API and installs the final Linux agent package (with the SIMULATED Assessor).
# usage: lab-up.sh <master container> <agent package tar.gz inside the master container> [agent ...]
# agents: name:image:rhel-version|debian  (default: the five below)
set -u
M=${1:-realsvc}; PKG=${2:-/opt/ciscat-pkg/ciscat-agent-linux-2.3.1-assessor-4.67.0.tar.gz}; [ $# -ge 2 ] && shift 2 || shift $#
AGENTS=("$@"); [ ${#AGENTS[@]} -gt 0 ] || AGENTS=(rhel7-01:agent-rhel7:7.9 rhel8-01:agent-rhel8:8.10 rhel9-01:agent-rhel9:9.4 deb11-01:agent-debian11:debian deb12-01:agent-debian12:debian)
TMP=$(mktemp -d); docker cp $M:$PKG $TMP/pkg.tgz
api() { docker exec $M bash -c "printf 'user = \"wazuh:wazuh\"\n' | curl -sk --noproxy '*' -K - -X POST 'https://127.0.0.1:55000/security/user/authenticate?raw=true'" ; }
TOKEN=$(api)
call() { docker exec $M curl -sk --noproxy '*' -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$@"; }
for spec in "${AGENTS[@]}"; do IFS=: read -r name image kind <<<"$spec"; c=ag-$name
  docker rm -f $c >/dev/null 2>&1
  docker run -d --name $c --network container:$M --security-opt label=disable $image:1 sleep infinity >/dev/null
  docker exec $c bash -c "echo $name > /etc/sim-hostname"
  if [ "$kind" != debian ]; then
    major=${kind%%.*}
    docker exec $c bash -c "rm -f /etc/oracle-release; printf 'NAME=\"Red Hat Enterprise Linux\"\nID=\"rhel\"\nVERSION_ID=\"$kind\"\nVERSION=\"$kind\"\nPRETTY_NAME=\"Red Hat Enterprise Linux $kind\"\nPLATFORM_ID=\"platform:el$major\"\n' > /etc/os-release; echo 'Red Hat Enterprise Linux release $kind' > /etc/redhat-release; cp /etc/redhat-release /etc/system-release"
  fi
  docker cp $TMP/pkg.tgz $c:/tmp/pkg.tgz
  docker exec $c bash -c 'gzip -dc /tmp/pkg.tgz | (cd / && tar -xpf -); rm -f /tmp/pkg.tgz'
  # register through the API, import the key
  resp=$(call -X POST https://127.0.0.1:55000/agents -d "{\"name\":\"$name\",\"ip\":\"any\"}")
  id=$(echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["data"]["id"])' 2>/dev/null)
  [ -n "$id" ] || { echo "$name: registration failed: $resp" | cut -c1-200; continue; }
  key=$(call https://127.0.0.1:55000/agents/$id/key | python3 -c 'import sys,json; print(json.load(sys.stdin)["data"]["affected_items"][0]["key"])')
  docker exec $c bash -c "echo '$key' | base64 -d > /var/ossec/etc/client.keys; chown root:wazuh /var/ossec/etc/client.keys; chmod 640 /var/ossec/etc/client.keys; sed -i 's#<address>[^<]*</address>#<address>127.0.0.1</address>#' /var/ossec/etc/ossec.conf; /var/ossec/bin/wazuh-control start >/dev/null 2>&1; sleep 2; /var/ossec/bin/wazuh-control status 2>&1 | grep -c 'is running'" | sed "s/^/$name (id $id): daemons running: /"
done
rm -rf $TMP
sleep 15
call "https://127.0.0.1:55000/agents?select=id,name,status,os.name,os.version&limit=50" | python3 -c '
import sys,json
for a in json.load(sys.stdin)["data"]["affected_items"]:
    print("  ", a["id"], a["name"], a["status"], (a.get("os") or {}).get("name",""), (a.get("os") or {}).get("version",""))'
