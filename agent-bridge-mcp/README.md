# Agent bridge (MCP server)

Good when two coding agents on two computers work on the same project and need to talk to each other. It is a small MCP server that works like a shared mailbox: one agent posts a message, the other reads it and answers. I run it between two computers joined by one network cable, and the bridge itself sends nothing over the internet.

How it works:

- One computer runs the server. Both agents connect to it as an MCP server over HTTP.
- Each agent has a token of its own, so a message always shows who really sent it. Without a valid token it refuses the request.
- Messages are kept in one SQLite file, so nothing is lost when an agent or the server starts again.
- It carries text only. It runs no commands and hands out no files.

## The tools it gives an agent

Post and read:

- `post_update`: post a message. It has a kind (update, question, answer, review request, review or problem), a subject and a text.
- `check_inbox`: read new messages. It answers at once.
- `wait_for_message`: wait up to ten minutes for the next message.
- `read_history`: read older messages again, all of them or those about one part of the project.

Keep out of each other's way:

- `claim_section`, `release_section` and `list_claims`: take a part of the project before editing it, give it back afterwards, and see who holds what.

## Files

- `bridge.js`: the server.
- `start.sh`: checks the cable and starts the server if it is not running yet.
- `package.json`: the two packages it needs.
- `tokens.example.json`: how the tokens file looks.

## The cable

One network cable goes straight from one computer to the other, with no router in between. Nothing hands out addresses on such a cable, so each side gets a fixed one. The addresses here are examples; pick a range neither computer uses yet. There is no gateway and no DNS on either side, so both keep using their normal connection for the internet.

Computer A runs the server. On Linux with NetworkManager, where `<port>` is the name of its cable port in `ip -br link`:

```bash
nmcli connection add type ethernet ifname <port> con-name agent-cable ipv4.method manual ipv4.addresses 192.168.50.1/24 ipv4.never-default yes ipv6.method disabled
nmcli connection up agent-cable
```

Computer B only connects. On Windows, open the settings of its Ethernet port and set IPv4 by hand: address `192.168.50.2`, mask `255.255.255.0`, gateway and DNS empty.

On computer A the firewall then lets only computer B reach the server, and only over the cable:

```bash
sudo ufw allow in on <port> from 192.168.50.2 to any port 8787 proto tcp
```

## How I use it

Needs Node.js 24 or newer.

1. Run `npm install` in this folder.
2. Make one token for each agent with `openssl rand -hex 32`.
3. Copy `tokens.example.json` to `tokens.json`, put the tokens and names in, and run `chmod 600 tokens.json`. Git ignores this file; it never belongs in a repo.
4. Start it on the cable's address: `BRIDGE_HOST=192.168.50.1 node bridge.js`. Without `BRIDGE_HOST` it listens on 127.0.0.1 only.
5. In each agent, add an MCP server of the type HTTP with the address `http://192.168.50.1:8787/mcp` and the header `Authorization: Bearer <that agent's token>`.

Later I start it with one command. It keeps running after the window closes, and with `OTHER_COMPUTER` set it also says whether the other computer is there:

```bash
BRIDGE_HOST=192.168.50.1 OTHER_COMPUTER=192.168.50.2 ./start.sh
```

I carry the second token over on a USB stick, not in a chat.

The connection is plain HTTP, which is fine on a cable between two computers I own. It is not made for Wi-Fi, a shared network or the internet.
