#!/bin/bash
# restart the API stand-in inside the container (never matches its own shell)
for p in $(ps -eo pid,args | awk '$2=="python3" && $3=="manager.py" {print $1}'); do kill $p 2>/dev/null; done
sleep 1; cd /tmp/mgr && (N_AGENTS=6 setsid nohup python3 manager.py /tmp/bridge /tmp/e2e-run > /tmp/mgr/log 2>&1 &); sleep 3
curl -s --noproxy "*" -m8 -X PUT -H "content-type: application/xml" --data "<agent_config><syscheck><directories>/etc/ssh</directories></syscheck></agent_config>" "http://127.0.0.1:8090/groups/app-sap/configuration" | head -c 160; echo
echo "agent.conf now:"; curl -s --noproxy "*" "http://127.0.0.1:8090/groups/app-sap/files/agent.conf?raw=true" | head -c 140; echo
echo "active syscheck of 001:"; curl -s --noproxy "*" "http://127.0.0.1:8090/agents/001/config/syscheck/syscheck" | head -c 300; echo
echo "broken XML:"; curl -s --noproxy "*" -X PUT -H "content-type: application/xml" --data "<agent_config>" "http://127.0.0.1:8090/groups/app-sap/configuration" | head -c 140; echo
