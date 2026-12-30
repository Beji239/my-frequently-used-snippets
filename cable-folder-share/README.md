# Folder share over a cable

Good for keeping the same folder on two computers. One side shares it, the other pulls it, and a fingerprint of every file shows that it arrived unchanged.

How it works:

- `list` writes the SHA-256 fingerprint of every file into `SHA256SUMS`.
- `serve` hands out only the files on that list, on one address.
- `pull` fetches only what is missing or different. A file that arrives changed is not kept.
- Files that exist only on the pulling side are named and left alone.

There is no password and no encryption, so it is only for a cable between two computers I own, with a firewall rule that lets in the other one. [agent-bridge-mcp](../agent-bridge-mcp) shows how I set up that cable.

## Files

- `folder_share.py`

## How I use it

On the computer that shares, again with `list` after every change:

```bash
python3 folder_share.py list ~/shared
python3 folder_share.py serve ~/shared 192.168.50.1
```

On the other one:

```bash
python3 folder_share.py pull ~/shared http://192.168.50.1:8788
```

Standard library only.
