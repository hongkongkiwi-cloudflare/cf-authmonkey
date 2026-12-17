#!/bin/sh
# Stage 13: incident forensics from logs
echo "=== STAGE13 START ==="
echo "--- ENOSPC / disk full events across system logs ---"
grep -h -i -E "No space left|disk is full|ENOSPC|out of disk space" /var/log/system/*.log 2>/dev/null | sed 's/^\(.\{0,190\}\).*/\1/' | sort | uniq -c | sort -rn | head -60
echo "--- first and last ENOSPC timestamps ---"
grep -h -i -E "No space left|disk is full" /var/log/system/*.log 2>/dev/null | head -3
grep -h -i -E "No space left|disk is full" /var/log/system/*.log 2>/dev/null | tail -3
echo "--- which programs hit ENOSPC ---"
grep -h -i -E "No space left|disk is full" /var/log/system/*.log 2>/dev/null | awk '{print $4}' | sort | uniq -c | sort -rn
echo "--- authmonkey errors ---"
grep -h -i "authmonkey" /var/log/system/*.log 2>/dev/null | sed 's/^\(.\{0,200\}\).*/\1/' | tail -40
echo "--- authmonkey in audit/configd ---"
grep -h -i "authmonkey" /var/log/audit/*.log /var/log/configd/*.log 2>/dev/null | sed 's/^\(.\{0,180\}\).*/\1/' | tail -20
echo "--- other service errors on 2026-12-15 ---"
grep -h "2026-12-15" /var/log/system/system_20261215.log 2>/dev/null | grep -i -E "error|fail|denied|cannot|unable" | sed 's/^\(.\{0,180\}\).*/\1/' | sort | uniq -c | sort -rn | head -50
echo "--- syslog-ng suspended fds / reopen ---"
grep -h -i -E "Suspending write|reopen" /var/log/system/system_20261215.log 2>/dev/null | wc -l
echo "--- vnstat errors ---"
grep -h -i "vnstat" /var/log/system/*.log 2>/dev/null | sed 's/^\(.\{0,150\}\).*/\1/' | tail -10
echo "--- unifi errors ---"
grep -h -i -E "unifi|mongo" /var/log/system/system_20261215.log 2>/dev/null | sed 's/^\(.\{0,180\}\).*/\1/' | tail -20
echo "--- netdata errors ---"
grep -h -i -E "netdata" /var/log/system/system_20261215.log 2>/dev/null | sed 's/^\(.\{0,180\}\).*/\1/' | tail -20
echo "--- crowdsec errors ---"
grep -h -i "crowdsec" /var/log/system/system_20261215.log 2>/dev/null | sed 's/^\(.\{0,180\}\).*/\1/' | tail -15
echo "--- dhcpd errors ---"
grep -h -i "dhcpd" /var/log/system/system_20261215.log 2>/dev/null | sed 's/^\(.\{0,180\}\).*/\1/' | tail -10
echo "--- unbound / resolver errors ---"
grep -h -i -E "unbound" /var/log/system/system_20261215.log 2>/dev/null | sed 's/^\(.\{0,180\}\).*/\1/' | tail -10
echo "--- hostwatch / tor / rustdesk errors ---"
grep -h -i -E "hostwatch|tor\[|rustdesk|hbb" /var/log/system/system_20261215.log 2>/dev/null | sed 's/^\(.\{0,180\}\).*/\1/' | tail -15
echo "=== STAGE13 END ==="
