#!/bin/sh
# dpkg: configure [old-version]; RPM: 1 on install, 2+ on upgrade (ADR-222).
upgrade=no
case ${1:-} in
    configure) [ -z "${2:-}" ] || upgrade=yes ;;
    [0-9]*) if [ "$1" -gt 1 ] 2>/dev/null; then upgrade=yes; fi ;;
esac
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || :
    # try-restart leaves a stopped service stopped.
    [ "$upgrade" = no ] || systemctl try-restart @SERVICE@ || :
fi
printf '%s\n' 'Configure /etc/zedhub, then enable @SERVICE@ explicitly. See /usr/share/doc/@PACKAGE@/README.'
exit 0
