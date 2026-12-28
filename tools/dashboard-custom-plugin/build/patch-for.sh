#!/bin/bash
# Which patch makes the custom plugin for a Wazuh tag, and the tag it was made on.
#   patch-for.sh v4.13.1     ->  patches/custom-4.13.patch v4.13.1
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
case "${1:?tag, for example v4.13.1}" in
    v4.9.0)               echo "$HERE/patches/custom-4.9.0.patch v4.9.0" ;;
    v4.9.[1-9])           echo "$HERE/patches/custom-4.9.patch v4.9.2" ;;
    v4.10.6)              echo "$HERE/patches/custom-4.10.patch v4.10.6" ;;
    v4.10.*|v4.11.*)      echo "$HERE/patches/custom-4.11.patch v4.11.2" ;;
    v4.12.*)              echo "$HERE/patches/custom-4.12.patch v4.12.0" ;;
    v4.13.*)              echo "$HERE/patches/custom-4.13.patch v4.13.1" ;;
    v4.14.[0-5])          echo "$HERE/patches/custom-4.14.0.patch v4.14.0" ;;
    v4.14.*)              echo "$HERE/custom.patch v4.14.7" ;;
    *) echo "no patch for $1 (only v4.9.0 to v4.14.x)" >&2; exit 1 ;;
esac
