#!/bin/sh
echo "=== STAGE14 START ==="
echo "--- unifi conf dir ---"
ls -la /usr/local/share/java/unifi/conf/
echo "--- unifi system.properties ---"
cat /usr/local/share/java/unifi/conf/system.properties 2>/dev/null
echo "--- unifi log4j2 ---"
cat /usr/local/share/java/unifi/conf/log4j2.xml 2>/dev/null | head -80
echo "--- unifi mongod log config ---"
grep -rn -i -E "mongod.log|logRotate|log_append|logpath" /usr/local/share/java/unifi/bin/ /usr/local/share/java/unifi/conf/ 2>/dev/null | head -20
echo "--- unifi data db dirs ---"
ls -la /usr/local/share/java/unifi/data/
echo "--- unifi db sizes ---"
du -x -d 1 -h /usr/local/share/java/unifi/data 2>/dev/null | sort -rh
echo "--- unifi logs sizes ---"
du -x -h /usr/local/share/java/unifi/logs 2>/dev/null
echo "=== STAGE14 END ==="
