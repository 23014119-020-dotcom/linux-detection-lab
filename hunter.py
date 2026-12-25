#!/usr/bin/env python3
"""The blue side: find what an attacker changed on a Linux computer.

It takes a snapshot of the places attackers use to stay on a machine, and later
compares a new snapshot with it. It only reads. It never changes the computer.

    sudo python3 hunter.py baseline baseline.json     (on a clean machine)
    sudo python3 hunter.py check baseline.json        (later, as often as you like)
"""

import argparse
import hashlib
import json
import os
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path

# What we watch, and the ATT&CK technique that a change there points to.
WATCHED = [
    ("etc/crontab", "T1053.003"),
    ("etc/cron.*/*", "T1053.003"),
    ("var/spool/cron/**/*", "T1053.003"),
    ("etc/systemd/system/**/*", "T1543.002"),
    ("etc/sudoers", "T1548.003"),
    ("etc/sudoers.d/*", "T1548.003"),
    ("etc/profile", "T1546.004"),
    ("etc/bash.bashrc", "T1546.004"),
    ("etc/profile.d/*", "T1546.004"),
]
WATCHED_IN_HOMES = [
    (".bashrc", "T1546.004"),
    (".profile", "T1546.004"),
    (".bash_profile", "T1546.004"),
    (".ssh/authorized_keys", "T1098.004"),
]
LOGS = ["auth.log", "syslog", "secure", "messages", "wtmp", "btmp"]
SETUID_FOLDERS = ["usr", "opt", "home", "root", "tmp", "var/tmp"]

NAMES = {
    "T1053.003": "Cron",
    "T1070.006": "Timestomp",
    "T1098.004": "SSH Authorized Keys",
    "T1136.001": "Create Local Account",
    "T1543.002": "Systemd Service",
    "T1546.004": "Unix Shell Configuration Modification",
    "T1548.001": "Setuid and Setgid",
    "T1548.003": "Sudo and Sudo Caching",
    "T1685.006": "Clear Linux or Mac System Logs",
}


@dataclass(frozen=True)
class Finding:
    technique: str
    what: str


def read_accounts(root):
    """Return {name: [user id, home folder]} from /etc/passwd."""
    accounts = {}
    try:
        lines = (root / "etc/passwd").read_text(errors="replace").splitlines()
    except OSError:
        return accounts
    for line in lines:
        parts = line.split(":")
        if len(parts) == 7 and parts[2].isdigit():
            accounts[parts[0]] = [int(parts[2]), parts[5]]
    return accounts


def describe(path):
    """Fingerprint of one file. The hash catches a change even if the attacker
    puts the old date back."""
    info = path.stat()
    try:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        digest = None  # exists, but we may not read it
    return {"hash": digest, "mode": stat.S_IMODE(info.st_mode), "owner": info.st_uid, "modified": info.st_mtime}


def find_setuid(root):
    """Programs that run with the rights of their owner, not of the user."""
    found = []
    for folder in SETUID_FOLDERS:
        for where, _, names in os.walk(root / folder):
            for name in names:
                path = Path(where, name)
                try:
                    mode = path.lstat().st_mode
                except OSError:
                    continue
                if stat.S_ISREG(mode) and mode & (stat.S_ISUID | stat.S_ISGID) and mode & 0o111:
                    found.append(path.relative_to(root).as_posix())
    return sorted(found)


def snapshot(root=Path("/")):
    root = Path(root)
    accounts = read_accounts(root)
    files = {}

    def add(path, technique):
        if path.is_file():
            files[path.relative_to(root).as_posix()] = {"technique": technique, **describe(path)}

    for pattern, technique in WATCHED:
        for path in root.glob(pattern):
            add(path, technique)
    for home in sorted({home for _, home in accounts.values()}):
        for name, technique in WATCHED_IN_HOMES:
            add(root / home.lstrip("/") / name, technique)

    logs = {name: (root / "var/log" / name).stat().st_size
            for name in LOGS if (root / "var/log" / name).is_file()}
    return {"taken": time.time(), "accounts": accounts, "files": files,
            "logs": logs, "setuid": find_setuid(root)}


def compare(before, after):
    """Return the Findings: everything that changed in a suspicious way."""
    findings = []

    def found(technique, what):
        findings.append(Finding(technique, what))

    for name, (uid, _) in after["accounts"].items():
        old = before["accounts"].get(name)
        if old is None:
            found("T1136.001", f"new account {name}" + (" with full root rights (user id 0)" if uid == 0 else ""))
        elif uid == 0 and old[0] != 0:
            found("T1136.001", f"account {name} now has full root rights (user id 0)")

    for path, now in after["files"].items():
        old = before["files"].get(path)
        if old and all(old[key] == now[key] for key in ("hash", "mode", "owner")):
            continue
        found(now["technique"], f"{'changed' if old else 'new'} file /{path}")
        # The content is new, but the date says it is old: someone set the date back.
        if now["modified"] < before["taken"] - 60 and (not old or old["hash"] != now["hash"]):
            found("T1070.006", f"/{path} is new content with an old date")

    for path in sorted(set(after["setuid"]) - set(before["setuid"])):
        found("T1548.001", f"new setuid program /{path}")

    for name, size in before["logs"].items():
        now = after["logs"].get(name)
        if now is None or now < size:
            found("T1685.006", f"log /var/log/{name} {'is gone' if now is None else 'got smaller'}")
    return findings


def not_readable(shot):
    return [f"/{path}" for path, item in shot["files"].items() if item["hash"] is None]


def printable(text):
    """File and account names can be chosen by an attacker."""
    return "".join(c if c.isprintable() else "?" for c in text)


def main(argv=None):
    cli = argparse.ArgumentParser(description="Find what an attacker changed on a Linux computer.")
    cli.add_argument("command", choices=["baseline", "check"])
    cli.add_argument("file", type=Path)
    cli.add_argument("--root", type=Path, default=Path("/"), help="folder to look in (default /)")
    args = cli.parse_args(argv)
    try:
        if args.command == "baseline":
            shot = snapshot(args.root)
            with args.file.open("x", encoding="utf-8") as file:  # "x" never overwrites
                json.dump(shot, file, indent=1)
            print(f"Saved {args.file}. Keep a copy on another machine, where an attacker cannot change it.")
            code = 0
        else:
            before = json.loads(args.file.read_text(encoding="utf-8"))
            shot = snapshot(args.root)
            findings = compare(before, shot)
            for f in findings:
                print(f"{f.technique} {NAMES[f.technique]}: {printable(f.what)}")
            print(f"{len(findings)} suspicious changes")
            code = 1 if findings else 0
    except (OSError, ValueError, KeyError) as error:
        print(f"Could not run: {error!r}", file=sys.stderr)
        return 2
    if not_readable(shot):
        print("Could not read, so not fully checked (try sudo): " + ", ".join(not_readable(shot)), file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
