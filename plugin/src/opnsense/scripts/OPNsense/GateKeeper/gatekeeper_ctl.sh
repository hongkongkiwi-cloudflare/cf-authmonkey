#!/bin/sh

# Manage the GateKeeper identity service from configd.

BIN=/usr/local/bin/gatekeeper
CONFIG=/usr/local/etc/gatekeeper/gatekeeper.toml
PIDFILE=/var/run/os_gatekeeper.pid
RC=/etc/rc.d/os_gatekeeper

reload_template() {
    if [ -x /usr/local/sbin/configctl ]; then
        /usr/local/sbin/configctl template reload OPNsense/GateKeeper >/dev/null 2>&1 || true
    fi
    mkdir -p "$(dirname "$CONFIG")" /var/db/gatekeeper
    chmod 700 /var/db/gatekeeper 2>/dev/null || true
}

is_running() {
    [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null
}

case "$1" in
    start)
        reload_template
        [ -x "$BIN" ] || { echo "gatekeeper binary missing: $BIN"; exit 1; }
        "$RC" start >/dev/null 2>&1 || "$RC" forcestart >/dev/null 2>&1
        echo "started"
        ;;
    stop)
        "$RC" stop >/dev/null 2>&1 || true
        echo "stopped"
        ;;
    restart)
        "$RC" stop >/dev/null 2>&1 || true
        "$0" start >/dev/null 2>&1
        echo "restarted"
        ;;
    status)
        if is_running; then
            echo "running"
        else
            echo "stopped"
        fi
        ;;
    reconfigure)
        reload_template
        if is_running; then
            "$RC" restart >/dev/null 2>&1 || "$0" restart >/dev/null 2>&1
        else
            "$0" start >/dev/null 2>&1
        fi
        echo "reconfigured"
        ;;
    userlist)
        "$BIN" user list --json --config "$CONFIG" 2>/dev/null
        ;;
    useradd)
        # $2 username, $3 comma-separated groups, $4 password file (removed after)
        if [ $# -lt 4 ]; then
            echo "usage: gatekeeper_ctl.sh useradd <user> <groups.csv> <password-file>"
            exit 1
        fi
        GROUP_ARGS=""
        for g in $(echo "$3" | tr ',' ' '); do
            GROUP_ARGS="$GROUP_ARGS --group $g"
        done
        # shellcheck disable=SC2086
        "$BIN" user add "$2" $GROUP_ARGS --password-file "$4" --config "$CONFIG" && rm -f "$4"
        ;;
    userdel)
        [ $# -ge 2 ] || { echo "usage: gatekeeper_ctl.sh userdel <user>"; exit 1; }
        "$BIN" user rm "$2" --yes --config "$CONFIG"
        ;;
    userpasswd)
        [ $# -ge 3 ] || { echo "usage: gatekeeper_ctl.sh userpasswd <user> <password-file>"; exit 1; }
        "$BIN" user passwd "$2" --password-file "$3" --config "$CONFIG" && rm -f "$3"
        ;;
    userenable)
        [ $# -ge 3 ] || { echo "usage: gatekeeper_ctl.sh userenable <user> on|off"; exit 1; }
        "$BIN" user enable "$2" "$3" --config "$CONFIG"
        ;;
    *)
        echo "usage: gatekeeper_ctl.sh {start|stop|restart|status|reconfigure|userlist|useradd|userdel|userpasswd|userenable}"
        exit 2
        ;;
esac
