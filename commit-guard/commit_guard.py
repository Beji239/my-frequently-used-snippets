#!/usr/bin/env python3
import ipaddress
import re
import subprocess
import sys
from pathlib import Path

ALWAYS = [
    ("a home folder path", re.compile(r"/home/[a-z_][\w.-]*|/Users/[A-Za-z][\w.-]*|[A-Za-z]:\\+Users\\+\w+")),
    ("a private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]


def git(*args, check=True):
    done = subprocess.run(["git", *args], capture_output=True, check=check)
    return done.stdout.decode("utf-8", "replace").rstrip("\n")


def address_forms(address):
    parts = str(address).split(".")
    numbers = [int(p) for p in parts]
    plain = r"\.".join(parts)
    backwards = r"\.".join(reversed(parts))
    tuple_form = r"\s*,\s*".join(parts)
    hexed = "".join(f"{n:02x}" for n in numbers)
    hexed_list = r"\s*,\s*".join(f"0x0?{n:x}" for n in numbers)
    return [
        rf"(?<![\d.]){plain}(?!\d|\.\d)",
        rf"(?<![\d.]){backwards}(?!\d|\.\d)",
        rf"(?<!\d){tuple_form}(?!\d)",
        rf"(?<![0-9a-f]){hexed}(?![0-9a-f])",
        rf"0x{hexed}(?![0-9a-f])",
        rf"{hexed_list}(?![0-9a-f])",
    ]


def private_words():
    path = Path(git("rev-parse", "--git-path", "info/private-words"))
    if not path.is_file():
        sys.exit(f"commit guard: write your private words in {path}, one on each line")
    checks = []
    for line in path.read_text(encoding="utf-8").splitlines():
        word = line.strip()
        if not word:
            continue
        try:
            forms = address_forms(ipaddress.IPv4Address(word))
        except ValueError:
            forms = [rf"(?<![^\W_]){re.escape(word)}(?![^\W_])"]
        checks.append(("a private word", re.compile("|".join(forms), re.IGNORECASE)))
    if not checks:
        sys.exit(f"commit guard: {path} is empty")
    return checks


def added_lines():
    name, number, inside = "", 0, False
    diff = git("-c", "core.quotePath=false", "diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv", "--text", "--no-renames", "--src-prefix=a/", "--dst-prefix=b/", "-U0")
    for line in diff.split("\n"):
        if line.startswith("diff --git "):
            name, inside = "", False
        elif not inside and line.startswith("+++ "):
            name = line[4:].removeprefix("b/")
        elif line.startswith("@@ "):
            number, inside = int(re.search(r"\+(\d+)", line).group(1)), True
        elif inside and line.startswith("+"):
            yield f"{name}:{number}", line[1:]
            number += 1


def added_names():
    names = git("-c", "core.quotePath=false", "diff", "--cached", "--name-only", "--no-renames", "--diff-filter=d", "-z")
    for name in filter(None, names.split("\0")):
        yield "the file name", name


def message_lines(path):
    for number, line in enumerate(Path(path).read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if line.startswith("# ------------------------ >8"):
            return
        if not line.startswith("#"):
            yield f"message:{number}", line


def find(lines, checks):
    found = []
    for where, line in lines:
        for what, pattern in checks:
            if pattern.search(line):
                hidden = any(p.search(where) for _, p in checks)
                found.append(f"{'a file with a private name' if hidden else where}: {what}")
    return found


def wrong_people():
    wanted = git("config", "--get", "guard.author", check=False)
    if not wanted:
        return ["set the one right author first: git config guard.author 'Name <address>'"]
    found = []
    for who in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
        if git("var", who).rsplit(" ", 2)[0] != wanted:
            found.append(f"{who} is not the author set in guard.author")
    return found


def main():
    checks = ALWAYS + private_words()
    if Path(sys.argv[0]).name == "commit-msg":
        problems = find(message_lines(sys.argv[1]), checks)
    else:
        problems = wrong_people() + find(added_names(), checks) + find(added_lines(), checks)
    for problem in problems:
        print(f"commit guard: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
