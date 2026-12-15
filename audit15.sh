#!/bin/sh
echo "=== S15 START ==="
echo "--- ENOSPC program counts (all system logs) ---"
grep -h -o -E "OPNsense.home [a-zA-Z0-9_.-]+" /var/log/system/*.log 2>/dev/null > /tmp/s15progs.txt
grep -h -i -E "No space left|disk is full" /var/log/system/*.log 2>/dev/null > /tmp/s15full.txt
wc -l /tmp/s15full.txt
awk '{print $4}' /tmp/s15full.txt | sort | uniq -c | sort -rn
echo "--- first/last ENOSPC ---"
head -2 /tmp/s15full.txt | cut -c1-160
tail -2 /tmp/s15full.txt | cut -c1-160
echo "--- authmonkey log lines (all) ---"
grep -h -i "authmonkey" /var/log/system/*.log 2>/dev/null | cut -c1-170 | tail -30
echo "--- authmonkey distinct messages ---"
grep -h -i "authmonkey" /var/log/system/*.log 2>/dev/null | sed 's/.*os_authmonkey [0-9]* - //' | cut -c1-120 | sort | uniq -c | sort -rn | head -20
echo "--- 2026-12-15 error programs ---"
grep -h "2026-12-15" /var/log/system/system_20261215.log 2>/dev/null | grep -i -E "error|fail|denied|cannot|unable|full" | awk '{print $4}' | sort | uniq -c | sort -rn | head -30
echo "--- 2026-12-15 distinct error messages ---"
grep -h "2026-12-15" /var/log/system/system_20261215.log 2>/dev/null | grep -i -E "error|fail|denied|cannot|unable|full" | sed 's/.*sequenceId="[0-9]*"\] //' | cut -c1-110 | sort | uniq -c | sort -rn | head -40
echo "--- unifi/mongo/netdata/crowdsec/dhcpd/tor/rustdesk/hostwatch errors today ---"
for p in unifi mongo netdata crowdsec dhcpd unbound tor rustdesk hostwatch lighttpd php; do
  n=$(grep -h -c -i "$p" /var/log/system/system_20261215.log 2>/dev/null)
  echo "prog=$p lines=$n"
done
echo "=== S15 END ==="
