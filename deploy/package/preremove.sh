#!/bin/sh
# dpkg: remove (not upgrade); RPM: 0 on final erase, 1+ while upgrading (ADR-222).
case ${1:-} in
    remove|0)
        if command -v systemctl >/dev/null 2>&1; then
            systemctl stop @SERVICE@ || :
            systemctl disable @SERVICE@ || :
        fi
        ;;
esac
exit 0
