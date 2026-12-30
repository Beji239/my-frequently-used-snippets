# Commit guard

Good when a private name or address must never end up in a repo. Git runs it before every commit, and it stops the commit if something private is in it.

What it stops:

- Any word from my private list, in the files, the file names and the commit message. An IPv4 address is also found written backwards, as a list of numbers and in hex.
- A path to a home folder, and a private key.
- A commit by anyone but the one right author.

It says where the problem is but never repeats the private word. It is a second pair of eyes; I still read everything myself.

## Files

- `commit_guard.py`

## How I use it

In the repo it should guard:

```bash
cp commit_guard.py .git/hooks/pre-commit
cp commit_guard.py .git/hooks/commit-msg
chmod +x .git/hooks/pre-commit .git/hooks/commit-msg
git config guard.author "Name <address>"
```

Then I write my private words in `.git/info/private-words`, one on each line. Git never commits that file. Standard library only.
