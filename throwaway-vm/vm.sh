#!/bin/bash
set -euo pipefail

usage() {
    echo "usage: vm.sh start IMAGE | run COMMAND... | send FILE... | stop" >&2
    exit 2
}

name=${VM_NAME:-test}
port=${VM_PORT:-2222}
key=${VM_KEY:-$HOME/.ssh/id_ed25519}
[[ $name =~ ^[a-zA-Z0-9_-]+$ && $port =~ ^[0-9]+$ ]] || usage
room=${XDG_RUNTIME_DIR:?}/throwaway-vm/$name
quiet=(-i "$key" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=3)

running() {
    [[ -f $room/pid ]] && grep -qsazFx "throwaway-$name" "/proc/$(cat "$room/pid")/cmdline"
}

start() {
    local image boot=()
    image=$(realpath -e "$1")
    if running; then
        echo "$name is already running" >&2
        exit 1
    fi
    if [[ -n ${VM_KERNEL:-} ]]; then
        boot=(-kernel "$VM_KERNEL" -append "${VM_APPEND:-root=/dev/vda rw console=ttyS0 quiet}")
        [[ -n ${VM_INITRD:-} ]] && boot+=(-initrd "$VM_INITRD")
    fi
    mkdir -p "$room"
    chmod 700 "$room"
    rm -f "$room/disk.qcow2"
    qemu-img create -q -f qcow2 -b "$image" -F "${VM_FORMAT:-qcow2}" "$room/disk.qcow2"
    qemu-system-x86_64 -name "throwaway-$name" -enable-kvm -cpu host -machine q35 \
        -smp "${VM_CPUS:-2}" -m "${VM_MEMORY:-1024}" "${boot[@]}" \
        -drive "file=$room/disk.qcow2,format=qcow2,if=virtio" \
        -netdev "user,id=n,restrict=on,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=n \
        -display none -monitor none -serial "file:$room/console.log" -daemonize -pidfile "$room/pid"
    for _ in {1..60}; do
        if ssh "${quiet[@]}" -p "$port" root@127.0.0.1 true 2>/dev/null; then
            echo "$name is ready"
            return
        fi
        sleep 1
    done
    echo "$name did not answer, see $room/console.log" >&2
    exit 1
}

stop() {
    if running; then
        local pid
        pid=$(cat "$room/pid")
        kill "$pid"
        for _ in {1..100}; do
            [[ -d /proc/$pid ]] || break
            sleep 0.1
        done
        if running; then
            kill -9 "$pid" 2>/dev/null || true
            sleep 1
        fi
    fi
    rm -f "$room/disk.qcow2" "$room/pid" "$room/console.log"
    [[ ! -d $room ]] || rmdir "$room"
}

[[ $# -gt 0 ]] || usage
command=$1
shift
case $command in
    start) [[ $# -eq 1 ]] || usage; start "$1" ;;
    run) [[ $# -gt 0 ]] || usage; ssh "${quiet[@]}" -p "$port" root@127.0.0.1 "$@" ;;
    send) [[ $# -gt 0 ]] || usage; scp -q "${quiet[@]}" -P "$port" -r -- "$@" root@127.0.0.1:/root/ ;;
    stop) stop ;;
    *) usage ;;
esac
