#!/bin/sh
# Stage 10: final details
echo "=== STAGE10 START ==="
echo "--- non-root processes ---"
ps -axo user,pid,command | awk '$1 !~ /^root$/ && $1 !~ /^\[/' | sort
echo "--- unifi / mongod ---"
ps -axo user,pid,command | grep -E 'unifi|mongo|java' | grep -v grep
echo "--- unisense temp file count and range ---"
find /var/db/unisense -maxdepth 1 -type f -name '.internet.*' | wc -l
find /var/db/unisense -maxdepth 1 -type f -name '.internet.*' -exec ls -lart {} + | head -3
find /var/db/unisense -maxdepth 1 -type f -name '.internet.*' -exec ls -lart {} + | tail -3
echo "--- unisense all files by name prefix ---"
ls -1 /var/db/unisense | sed 's/\.[A-Za-z0-9_]*$//' | sort | uniq -c
echo "--- unisense dirs ---"
find /var/db/unisense -maxdepth 2 -type d
echo "--- unisense keep/shield ---"
ls -la /var/db/unisense/keep /var/db/unisense/shield 2>/dev/null
echo "--- unisense scripts ---"
ls -la /usr/local/opnsense/scripts/unisense/ 2>/dev/null
grep -rn -i -E 'retention|cleanup|unlink|remove|keep|days|purge' /usr/local/opnsense/scripts/unisense/*.py 2>/dev/null | head -40
echo "--- netdata db config ---"
grep -n -A20 -i '\[db\]' /usr/local/etc/netdata/netdata.conf 2>/dev/null
echo "--- netdata full conf ---"
cat /usr/local/etc/netdata/netdata.conf 2>/dev/null
echo "--- netdata default health disk alarms ---"
ls /usr/local/lib/netdata/conf.d/health.d/ 2>/dev/null | head -40
echo "--- netdata disk_space alarm content ---"
cat /usr/local/lib/netdata/conf.d/health.d/disk_space.conf 2>/dev/null
echo "--- netdata alarm status ---"
ls -la /usr/local/etc/netdata/ 2>/dev/null
echo "--- crowdsec config.yaml full ---"
cat /usr/local/etc/crowdsec/config.yaml 2>/dev/null
echo "--- crowdsec log dir ---"
ls -la /var/log/crowdsec/
echo "--- netflow backup / bck creators ---"
grep -rn -i 'bck' /usr/local/opnsense/scripts/netflow/ /usr/local/etc/rc.d/netflow /usr/local/opnsense/service/configd/actions.d/ 2>/dev/null | head -20
ls /usr/local/opnsense/service/configd/actions.d/ | grep -i -E 'netflow|backup'
echo "--- mongodb / unifi db ---"
ls -la /var/db/mongodb/
du -x -d 1 -h /var/db/unifi-db-salvage 2>/dev/null
echo "--- mongod config ---"
grep -n -i -E 'dbPath|logpath|smallfiles|journal' /usr/local/etc/mongodb.conf 2>/dev/null
echo "--- unifi data dir ---"
du -x -d 2 -h /usr/local/unifi 2>/dev/null | sort -rh | head -20
echo "=== STAGE10 END ==="
