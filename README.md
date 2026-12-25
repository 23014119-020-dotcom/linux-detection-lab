# Linux Detection Lab

A small red team and blue team exercise in one container. It acts out 11 steps that attackers
take after they get into a Linux server, and then answers one question:
**which of them would we have noticed?**

## The problem

Many teams have security tools but have never checked if an alert really appears when something
bad happens. This lab checks it, writes down what was missed, and says what would be needed to
see it.

## Result

**9 of 11 techniques were detected.** The full table is in [results/coverage.md](results/coverage.md).

| Detected | Missed |
| --- | --- |
| hidden root account, SSH key, cron job, fake service, setuid program, sudo rule, login script, false file date, emptied log | reading the password hashes, listing the accounts |

The two missed steps only *read* files. That leaves no change on the disk, so a tool that compares
snapshots can never see them. They need live monitoring, such as Linux audit rules.

## Run the lab

You need Docker. From this folder:

```bash
docker run --rm --network none -v "$PWD:/lab" -w /lab python:3.13-slim python lab.py
```

The container has no network and is deleted at the end. The lab refuses to run outside a
container. Every step is harmless: each "payload" is `/bin/true`, a comment or a fake key. After
each step everything is put back, and the lab checks that it really is back.

## Use the hunter on a real server

`hunter.py` is the blue side. It works alone, needs only Python 3.11 or newer, and only reads:

```bash
sudo python3 hunter.py baseline baseline.json    # on a clean server
sudo python3 hunter.py check baseline.json       # later
```

```text
T1053.003 Cron: new file /etc/cron.d/lab-update
1 suspicious changes
```

Exit code: 0 nothing found, 1 suspicious changes, 2 it could not run. Use it only on computers
that you own or look after.

## How it works

1. `hunter.py` takes a snapshot: accounts, setuid programs, log sizes, and a SHA-256 hash of
   files that attackers like to change.
2. `lab.py` does one attacker step.
3. `hunter.py` compares a new snapshot with the old one and names the
   [MITRE ATT&CK](https://attack.mitre.org/matrices/enterprise/linux/) technique.
4. A step counts as detected only if the **right** technique is named.

Changing a file and putting its old date back does not help the attacker, because the hash is
different. The old date on new content is even a clue by itself.

## Limits

- I wrote both sides, so 9 of 11 is not a general score. A real attacker would try things this
  hunter does not know.
- An administrator's normal work, such as a new account or an installed package, is reported
  too. A person has to decide. Log rotation also looks like an emptied log.
- It compares two moments. Something added and removed between them is not seen.
- An attacker with root rights can change the baseline or the tool. Keep a copy on another machine.

## Tests

```bash
pip install pytest
python -m pytest
```

The tests use a fake disk in a temporary folder. They also check that normal work, such as a
growing log, is not reported.

## How it was built

Built with help from an AI assistant (Claude).

## Copyright

Copyright 2026 Muhammad Qasim Imtiaz. All rights reserved.
