#!/usr/bin/env python3
"""The red side: act out attacker steps, and measure which ones the hunter sees.

For every technique the lab does four things:
  1. take a clean snapshot
  2. do the attacker's step (harmless: every "payload" is /bin/true or a comment)
  3. run the hunter and write down if the right technique was reported
  4. put everything back, and check that it really is back

Run it only in a throwaway container. It refuses to run anywhere else.
"""

import argparse
import os
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import hunter

FAKE_KEY = "ssh-ed25519 LAB-ONLY-NOT-A-REAL-KEY lab@example\n"


@dataclass
class Technique:
    id: str
    name: str
    story: str
    touches: list  # files that are saved before and put back after
    act: object  # the function that does the step
    if_missed: str = ""


def append(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as file:
        file.write(text)


def new_account(root):
    append(root / "etc/passwd", "labghost:x:0:0::/root:/bin/sh\n")


def ssh_key(root):
    append(root / "root/.ssh/authorized_keys", FAKE_KEY)


def cron_job(root):
    append(root / "etc/cron.d/lab-update", "0 3 * * * root /bin/true\n")


def service(root):
    append(root / "etc/systemd/system/lab-update.service", "[Service]\nExecStart=/bin/true\n")


def setuid_copy(root):
    target = root / "tmp/.lab-true"
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy("/bin/true", target)
    target.chmod(0o4755)


def sudo_rule(root):
    append(root / "etc/sudoers.d/lab", "labuser ALL=(root) NOPASSWD: /bin/true\n")


def shell_start(root):
    append(root / "root/.bashrc", "# lab: an attacker would start a program here\n")


def old_date(root):
    path = root / "etc/profile.d/lab.sh"
    append(path, "# lab\n")
    two_years_ago = time.time() - 2 * 365 * 86400
    os.utime(path, (two_years_ago, two_years_ago))


def clear_log(root):
    (root / "var/log/auth.log").write_text("")


def read_passwords(root):
    (root / "etc/shadow").read_bytes()  # read only: nothing is kept or shown


def list_accounts(root):
    (root / "etc/passwd").read_text()


NO_TRACE = "Reading leaves no change on the disk. It needs live monitoring, for example a Linux audit rule on this file."

TECHNIQUES = [
    Technique("T1136.001", "Create Local Account", "Add a hidden second root account",
              ["etc/passwd"], new_account),
    Technique("T1098.004", "SSH Authorized Keys", "Add an SSH key to come back without a password",
              ["root/.ssh/authorized_keys"], ssh_key),
    Technique("T1053.003", "Cron", "Run a program every night", ["etc/cron.d/lab-update"], cron_job),
    Technique("T1543.002", "Systemd Service", "Install a fake update service",
              ["etc/systemd/system/lab-update.service"], service),
    Technique("T1548.001", "Setuid and Setgid", "Hide a program that runs as root", ["tmp/.lab-true"], setuid_copy),
    Technique("T1548.003", "Sudo and Sudo Caching", "Allow sudo without a password", ["etc/sudoers.d/lab"], sudo_rule),
    Technique("T1546.004", "Unix Shell Configuration Modification", "Start a program at every login",
              ["root/.bashrc"], shell_start),
    Technique("T1070.006", "Timestomp", "Add a file and give it a two year old date",
              ["etc/profile.d/lab.sh"], old_date),
    Technique("T1685.006", "Clear Linux or Mac System Logs", "Empty the login log", ["var/log/auth.log"], clear_log),
    Technique("T1003.008", "/etc/passwd and /etc/shadow", "Read the password hashes",
              [], read_passwords, NO_TRACE),
    Technique("T1087.001", "Local Account Discovery", "List the accounts", [], list_accounts,
              NO_TRACE + " Normal programs also read it all day, so an alert here would be noisy."),
]


def prepare(root):
    """Small containers miss some files that every real server has."""
    for name in ("etc/cron.d", "etc/sudoers.d", "etc/systemd/system", "etc/profile.d", "root/.ssh", "var/log", "tmp"):
        (root / name).mkdir(parents=True, exist_ok=True)
    log = root / "var/log/auth.log"
    if not log.exists() or not log.stat().st_size:
        log.write_text("lab: a few old log lines\n" * 20)


class Saved:
    """Remember files, and put them back exactly as they were."""

    def __init__(self, root, names):
        self.files = {}
        for path in (root / name for name in names):
            self.files[path] = (path.read_bytes(), path.stat()) if path.exists() else None

    def restore(self):
        for path, old in self.files.items():
            if old is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(old[0])
                path.chmod(old[1].st_mode & 0o7777)
                os.utime(path, (old[1].st_atime, old[1].st_mtime))


def run(root, techniques=TECHNIQUES):
    """Return (technique, detected, what the hunter said) for each technique."""
    results = []
    for technique in techniques:
        before = hunter.snapshot(root)
        saved = Saved(root, technique.touches)
        try:
            technique.act(root)
            findings = hunter.compare(before, hunter.snapshot(root))
        finally:
            saved.restore()
        left = hunter.compare(before, hunter.snapshot(root))
        if left:
            raise RuntimeError(f"{technique.id} was not cleaned up: {left}")
        seen = [f.what for f in findings if f.technique == technique.id]
        results.append((technique, bool(seen), "; ".join(seen)))
    return results


def report(results):
    detected = sum(ok for _, ok, _ in results)
    lines = ["# Detection coverage", "", f"**{detected} of {len(results)} techniques were detected.**", "",
             "| ATT&CK | Technique | What the attacker did | Detected | What the hunter said |",
             "| --- | --- | --- | --- | --- |"]
    for t, ok, seen in results:
        lines.append(f"| {t.id} | {t.name} | {t.story} | {'yes' if ok else '**NO**'} | {seen or '-'} |")
    missed = [t for t, ok, _ in results if not ok]
    if missed:
        lines += ["", "## Missed, and what would be needed", ""]
        lines += [f"- **{t.id} {t.name}**: {t.if_missed or 'the hunter needs a new rule.'}" for t in missed]
    return "\n".join(lines) + "\n"


def in_container():
    return Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()


def main(argv=None):
    cli = argparse.ArgumentParser(description="Act out attacker steps in a container and measure detection.")
    cli.add_argument("--out", type=Path, help="also write the report to this file")
    args = cli.parse_args(argv)
    if not in_container() or os.geteuid() != 0:
        print("This lab changes system files, so it runs only as root in a throwaway container.\n"
              "See the README for the docker command.", file=sys.stderr)
        return 2
    root = Path("/")
    prepare(root)
    text = report(run(root))
    print(text, end="")
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
