#!/bin/sh
here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd) || exit 1
address=${BRIDGE_HOST:?set BRIDGE_HOST to the address of the cable on this computer}
port=${BRIDGE_PORT:-8787}

finish() {
    if [ -t 0 ]; then
        printf 'Press Enter to close. '
        read -r _
    fi
    exit "$1"
}

listening() {
    ss -Hltn "src $address and sport = :$port" | grep -q .
}

if ! ip -br -4 addr show up | grep -qF " $address/"; then
    echo "Cable: not connected. Plug it in and start this again."
    finish 1
fi
echo "Cable: connected"

if listening; then
    echo "Bridge: already running"
else
    cd "$here" || finish 1
    BRIDGE_HOST=$address BRIDGE_PORT=$port setsid nohup node bridge.js >> bridge.log 2>&1 < /dev/null &
    tries=0
    until listening || [ "$tries" -ge 20 ]; do
        sleep 0.5
        tries=$((tries + 1))
    done
    if ! listening; then
        echo "Bridge: did not start, see $here/bridge.log"
        finish 1
    fi
    echo "Bridge: started"
fi

if [ -n "$OTHER_COMPUTER" ]; then
    ping -c 1 -W 1 "$OTHER_COMPUTER" > /dev/null 2>&1
    if ip neigh show "$OTHER_COMPUTER" | grep -qE 'REACHABLE|DELAY|PROBE|STALE'; then
        echo "Other computer: seen on the cable"
    else
        echo "Other computer: not seen, is it on?"
    fi
fi
finish 0
