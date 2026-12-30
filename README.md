# My frequently used snippets

I keep this repo for my own reference. These are pieces of code I come back to often, most of them taken from AgentalSec, my security monitor for Linux, and trimmed so each one stands on its own. The code carries no comments on purpose; the README in each folder says what the snippet is good for and how I use it.

They are written for Python 3.10 or newer on Linux, except `agent-bridge-mcp`, which runs on Node.js, and `throwaway-vm`, a Bash script.

## The snippets

- [dashboard-one-time-link](dashboard-one-time-link): open a local web dashboard without putting a key in the page or the address bar.
- [local-web-guards](local-web-guards): the headers and checks I put on any Flask app that listens on 127.0.0.1.
- [untrusted-data-fence](untrusted-data-fence): clean and wrap text an attacker can write before a language model reads it.
- [redirect-safe-http](redirect-safe-http): outgoing requests that a redirect cannot turn toward the local network.
- [model-provider-adapter](model-provider-adapter): talk to OpenAI-style and Anthropic-style model APIs with one conversation format.
- [root-action-helper](root-action-helper): run a few fixed actions as root after one password, from an app that runs as a normal user.
- [read-only-root-helper](read-only-root-helper): read a few root-only files through `sudo -n` with no argument the caller controls.
- [secrets-split-and-encryption](secrets-split-and-encryption): keep keys in `.env`, out of the config file, and encrypted to this machine.
- [hash-chained-journal](hash-chained-journal): a SQLite journal where editing or deleting a row breaks the chain.
- [own-activity-check](own-activity-check): tell from the process tree whether a process came from my own test run.
- [module-host](module-host): start optional add-ons as child processes that use no memory while switched off.
- [ebpf-camera](ebpf-camera): watch every program start and every outgoing connection from the kernel.
- [agent-bridge-mcp](agent-bridge-mcp): an MCP server that lets two coding agents on two computers post and read messages over one network cable.
- [commit-guard](commit-guard): stop a commit that carries a private name or address, or the wrong author.
- [cable-folder-share](cable-folder-share): keep the same folder on two computers, with a fingerprint for every file.
- [throwaway-vm](throwaway-vm): start a fresh virtual computer cut off from the network, test in it, throw it away.

## License

MIT, see [LICENSE](LICENSE).
