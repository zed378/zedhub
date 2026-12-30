#!/bin/sh
# dpkg: remove/purge; RPM: 0 on final erase, 1+ while upgrading (ADR-222).
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || :
fi
case ${1:-} in
    remove|purge|0)
        printf '%s\n' 'Preserved /var/lib/zedhub/@STATE@ and operator files in /etc/zedhub, including keys and certificates.'
        ;;
esac
exit 0
