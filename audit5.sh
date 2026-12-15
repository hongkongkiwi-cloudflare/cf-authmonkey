#!/bin/sh
# Stage 5: syslog-ng / circular logging config
echo "=== STAGE5 START ==="
echo "--- /usr/local/etc/syslog-ng.conf ---"
cat /usr/local/etc/syslog-ng.conf 2>/dev/null
echo "--- syslog-ng conf.d listing ---"
ls -la /usr/local/etc/syslog-ng.conf.d/ 2>/dev/null
ls -la /usr/local/etc/syslog-ng/ 2>/dev/null
echo "--- syslog-ng conf.d contents ---"
for f in /usr/local/etc/syslog-ng.conf.d/*; do
  echo "### FILE: $f"
  cat "$f" 2>/dev/null
done
echo "--- syslog-ng running? ---"
ps auxww | grep -i -E 'syslog|syslogd' | grep -v grep
echo "--- /etc/syslog.conf ---"
cat /etc/syslog.conf 2>/dev/null
echo "--- /etc/rc.conf syslog lines ---"
grep -n -i -E 'syslog|newsyslog' /etc/rc.conf /etc/rc.conf.d/* 2>/dev/null
echo "--- config.xml syslog section ---"
sed -n '/<syslog>/,/<\/syslog>/p' /conf/config.xml 2>/dev/null
echo "--- config.xml logsize/circular greps ---"
grep -n -i -E 'logsize|circular|logfilesize|rotate|retention|diskspace|disk_' /conf/config.xml 2>/dev/null | head -80
echo "--- /var/log ls -la (top level) ---"
ls -la /var/log/ 2>/dev/null
echo "--- /var/log subdirs ---"
find /var/log -maxdepth 1 -type d 2>/dev/null
echo "=== STAGE5 END ==="
