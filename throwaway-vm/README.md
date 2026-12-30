# Throwaway virtual computer

Good for trying something that should not touch my own computer. Every start is fresh, and it cannot reach the internet or the home network.

How it works:

- The image is only read. Every change goes into a layer that `stop` deletes.
- The only way in is SSH from this computer.

## Files

- `vm.sh`

## How I use it

It needs QEMU, KVM and a Linux image that lets root in with my SSH key.

```bash
./vm.sh start image.qcow2
./vm.sh send test.sh
./vm.sh run bash /root/test.sh
./vm.sh stop
```

Settings, all optional:

- `VM_NAME` and `VM_PORT`: a different pair for each one, to run several at once.
- `VM_KEY`: the SSH key, `~/.ssh/id_ed25519` if not set.
- `VM_CPUS` and `VM_MEMORY`: 2 and 1024 MB if not set.
- `VM_FORMAT`: `raw` for a raw image.
- `VM_KERNEL`, `VM_INITRD` and `VM_APPEND`: for an image without a boot loader.
