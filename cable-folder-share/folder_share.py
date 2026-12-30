#!/usr/bin/env python3
import argparse
import hashlib
import ipaddress
import os
import re
import sys
import tempfile
import urllib.parse
import urllib.request
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath

LIST = "SHA256SUMS"
PART = LIST + ".part"
OWN = (LIST, PART)
LINE = re.compile(r"([0-9a-f]{64})  \./(.+)")
CHUNK = 1024 * 1024
MAX_LIST = 16 * CHUNK


def fingerprint(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        while chunk := file.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def safe_name(name):
    path = PurePosixPath(name)
    plain = not any(ord(c) < 32 or c in '\\:*?"<>|' for c in name)
    return plain and not path.is_absolute() and ".." not in path.parts and str(path) == name and name not in OWN


def files_in(folder):
    for path in sorted(folder.rglob("*")):
        if path.is_file() and not path.is_symlink():
            name = path.relative_to(folder).as_posix()
            if name not in OWN:
                yield name, path


def write_list(folder):
    lines = []
    for name, path in files_in(folder):
        if not safe_name(name):
            sys.exit(f"this name cannot be shared: {name!r}")
        lines.append(f"{fingerprint(path)}  ./{name}\n")
    part = folder / PART
    part.unlink(missing_ok=True)
    part.write_text("".join(lines), encoding="utf-8", newline="\n")
    os.replace(part, folder / LIST)
    print(f"{len(lines)} files listed")


def read_list(text):
    wanted = {}
    for line in text.splitlines():
        found = LINE.fullmatch(line)
        if not found or not safe_name(found[2]):
            raise ValueError(f"the list has a line that is not allowed: {line!r}")
        wanted[found[2]] = found[1]
    return wanted


class ListedOnly(SimpleHTTPRequestHandler):
    def send_head(self):
        name = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path).lstrip("/")
        root = Path(self.directory).resolve()
        try:
            listed = {LIST} | read_list((root / LIST).read_text(encoding="utf-8")).keys()
        except (OSError, ValueError):
            self.send_error(500, "the list cannot be read")
            return None
        path = root / name
        if name not in listed or not path.is_file() or path.resolve() != path:
            self.send_error(404)
            return None
        return super().send_head()


def serve(folder, address, port):
    if ipaddress.ip_address(address).is_unspecified:
        sys.exit("give the address of the cable, not every address of this computer")
    if not (folder / LIST).is_file():
        sys.exit("write the list first")
    read_list((folder / LIST).read_text(encoding="utf-8"))
    with ThreadingHTTPServer((address, port), partial(ListedOnly, directory=str(folder))) as server:
        print(f"sharing {folder} on http://{address}:{port}")
        server.serve_forever()


def fetch(opener, url, target, wanted):
    digest = hashlib.sha256()
    target.parent.mkdir(parents=True, exist_ok=True)
    handle, part = tempfile.mkstemp(dir=target.parent, prefix=".part-")
    try:
        with os.fdopen(handle, "wb") as file, opener.open(url, timeout=30) as answer:
            while chunk := answer.read(CHUNK):
                digest.update(chunk)
                file.write(chunk)
        if digest.hexdigest() != wanted:
            return False
        os.replace(part, target)
        return True
    finally:
        Path(part).unlink(missing_ok=True)


def pull(folder, url):
    folder.mkdir(parents=True, exist_ok=True)
    base = url.rstrip("/")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f"{base}/{LIST}", timeout=30) as answer:
        text = answer.read(MAX_LIST + 1)
    if len(text) > MAX_LIST:
        sys.exit("the list is too long")
    wanted = read_list(text.decode("utf-8"))
    fetched, wrong = 0, []
    for name, digest in wanted.items():
        target = folder / name
        if not target.resolve().is_relative_to(folder) or target.is_symlink():
            sys.exit(f"a link in the folder leads elsewhere: {name}")
        if target.is_file() and fingerprint(target) == digest:
            continue
        if fetch(opener, f"{base}/{urllib.parse.quote(name)}", target, digest):
            fetched += 1
        else:
            wrong.append(name)
    extra = [name for name, _ in files_in(folder) if name not in wanted]
    print(f"{len(wanted)} files listed, {fetched} fetched, {len(wrong)} arrived changed, {len(extra)} only here")
    for name in wrong:
        print(f"  arrived changed, not kept: {name}")
    for name in extra:
        print(f"  only here, left alone: {name}")
    return 1 if wrong else 0


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("list", "serve", "pull"):
        commands.add_parser(name).add_argument("folder", type=lambda p: Path(p).resolve())
    commands.choices["serve"].add_argument("address")
    commands.choices["serve"].add_argument("--port", type=int, default=8788)
    commands.choices["pull"].add_argument("url")
    args = parser.parse_args()
    if args.command == "list":
        return write_list(args.folder)
    if args.command == "serve":
        return serve(args.folder, args.address, args.port)
    return pull(args.folder, args.url)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as problem:
        sys.exit(f"folder share: {problem}")
