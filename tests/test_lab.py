import json
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import hunter  # noqa: E402
import lab  # noqa: E402

MISSED = {"T1003.008", "T1087.001"}


@pytest.fixture
def root(tmp_path):
    """A tiny fake Linux disk, so the tests never touch the real one."""
    lab.prepare(tmp_path)
    (tmp_path / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\nali:x:1000:1000::/home/ali:/bin/bash\n")
    (tmp_path / "etc/shadow").write_text("root:*:1::::::\n")
    (tmp_path / "root/.bashrc").write_text("# normal\n")
    (tmp_path / "etc/crontab").write_text("# normal\n")
    (tmp_path / "home/ali").mkdir(parents=True)
    return tmp_path


def changes(root, act):
    before = hunter.snapshot(root)
    act()
    return [(f.technique, f.what) for f in hunter.compare(before, hunter.snapshot(root))]


# --- the lab

def test_coverage_is_exactly_what_we_claim(root):
    results = lab.run(root)
    assert {t.id for t, ok, _ in results if not ok} == MISSED
    text = lab.report(results)
    assert "**9 of 11 techniques were detected.**" in text
    assert all(f"**{i} " in text for i in MISSED)


def test_lab_puts_everything_back(root):
    def picture():
        return {p.relative_to(root): (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime)
                for p in root.rglob("*") if p.is_file()}
    before = picture()
    lab.run(root)
    assert picture() == before


def test_lab_cleans_up_even_if_a_step_fails(root):
    def broken(where):
        lab.cron_job(where)
        raise OSError("boom")
    with pytest.raises(OSError):
        lab.run(root, [lab.Technique("T1053.003", "", "", ["etc/cron.d/lab-update"], broken)])
    assert not (root / "etc/cron.d/lab-update").exists()


def test_lab_refuses_outside_a_container(monkeypatch, capsys):
    monkeypatch.setattr(lab, "in_container", lambda: False)
    monkeypatch.setattr(lab, "prepare", lambda _: pytest.fail("changed the computer"))
    assert lab.main([]) == 2
    assert "throwaway container" in capsys.readouterr().err


# --- the hunter

def test_nothing_changed_means_no_findings(root):
    assert changes(root, lambda: None) == []


def test_normal_work_is_not_reported(root):
    def work():
        with (root / "var/log/auth.log").open("a") as file:
            file.write("a new log line\n")
        (root / "etc/hostname").write_text("server\n")
        (root / "home/ali/notes.txt").write_text("hello\n")
        os.utime(root / "etc/crontab")  # opened and saved without a change
    assert changes(root, work) == []


def test_key_in_a_normal_users_home(root):
    assert changes(root, lambda: lab.append(root / "home/ali/.ssh/authorized_keys", lab.FAKE_KEY)) == [
        ("T1098.004", "new file /home/ali/.ssh/authorized_keys")]


def test_existing_user_becomes_root(root):
    passwd = root / "etc/passwd"
    found = changes(root, lambda: passwd.write_text(passwd.read_text().replace("ali:x:1000", "ali:x:0")))
    assert found == [("T1136.001", "account ali now has full root rights (user id 0)")]


def test_changed_file_with_its_old_date_put_back(root):
    path = root / "etc/crontab"
    old = time.time() - 9999
    os.utime(path, (old, old))

    def act():
        path.write_text("0 3 * * * root /bin/true\n")
        os.utime(path, (old, old))
    assert [t for t, _ in changes(root, act)] == ["T1053.003", "T1070.006"]


def test_deleted_log(root):
    assert changes(root, (root / "var/log/auth.log").unlink) == [("T1685.006", "log /var/log/auth.log is gone")]


def test_command_line(root, tmp_path_factory, capsys):
    file = tmp_path_factory.mktemp("out") / "baseline.json"
    options = [str(file), "--root", str(root)]
    assert hunter.main(["baseline", *options]) == 0
    assert hunter.main(["check", *options]) == 0
    lab.cron_job(root)
    assert hunter.main(["check", *options]) == 1
    assert "T1053.003 Cron: new file /etc/cron.d/lab-update" in capsys.readouterr().out
    saved = file.read_text()
    assert hunter.main(["baseline", *options]) == 2  # a clean baseline is never overwritten
    assert file.read_text() == saved
    file.write_text(json.dumps({}))
    assert hunter.main(["check", *options]) == 2


def test_names_cannot_control_the_terminal():
    assert hunter.printable("a\x1b[31mb\n") == "a?[31mb?"
