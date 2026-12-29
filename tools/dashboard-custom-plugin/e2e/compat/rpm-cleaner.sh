#!/bin/bash
# deletes rpm files older than 4 minutes (they are copied into the container right after the download) and keeps the disk from filling
while true; do find /home/builder/wzpkg -name '*.rpm' -mmin +4 -delete 2>/dev/null; find /home/builder/wzpkg -name '*.part' -mmin +30 -delete 2>/dev/null; sleep 120; done
