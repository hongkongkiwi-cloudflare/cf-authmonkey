#!/bin/sh
# Stage 2: newsyslog + logging config
echo "=== STAGE2 START ==="
echo "--- /etc/newsyslog.conf ---"
cat /etc/newsyslog.conf
echo "--- /etc/newsyslog.conf.d listing ---"
ls -la /etc/newsyslog.conf.d/
echo "--- /etc/newsyslog.conf.d contents ---"
for f in /etc/newsyslog.conf.d/*; do
  echo "### FILE: $f"
  cat "$f"
done
echo "--- newsyslog cron entry ---"
grep -rn newsyslog /etc/crontab /var/cron/tabs/ /etc/periodic/ 2>/dev/null
echo "--- newsyslog -n dry run (verbose list) ---"
/usr/sbin/newsyslog -n -v 2>&1 | head -100
echo "=== STAGE2 END ==="
