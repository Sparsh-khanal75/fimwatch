import json
import os
from pathlib import Path

import pytest

from fimwatch.cli import main
from fimwatch.core import TamperError, build_baseline, compare, load_baseline, snapshot

KEY = b"test-key-not-secret"


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "srv"
    (root / "etc" / "sudoers.d").mkdir(parents=True)
    (root / "etc" / "passwd").write_text("root:x:0:0::/root:/bin/bash\n")
    (root / "app").mkdir()
    (root / "app" / "server.py").write_text("print('hi')\n")
    (root / "app" / "debug.log").write_text("noise\n")
    os.symlink("server.py", root / "app" / "current")
    return root


def kinds(root: Path, before: dict) -> list[tuple[str, str, str]]:
    return [(c.kind, Path(c.path).name, c.severity) for c in compare(before, snapshot([root], ["*.log"]))]


def test_no_changes(tree):
    assert kinds(tree, snapshot([tree], ["*.log"])) == []


def test_detects_each_kind_of_change_with_severity(tree):
    before = snapshot([tree], ["*.log"])
    (tree / "etc" / "passwd").write_text("root:x:0:0::/root:/bin/bash\nbackdoor:x:0:0::/:/bin/sh\n")
    (tree / "etc" / "sudoers.d" / "99-backdoor").write_text("backdoor ALL=(ALL) NOPASSWD:ALL\n")
    (tree / "app" / "server.py").write_text("print('hacked')\n")
    (tree / "app" / "current").unlink()
    os.symlink("/tmp/evil.py", tree / "app" / "current")
    shell = tree / "app" / "helper"
    shell.write_text("#!/bin/sh\n")
    shell.chmod(0o4755)
    (tree / "app" / "debug.log").write_text("excluded, so ignored\n")

    found = kinds(tree, before)
    assert ("modified", "passwd", "critical") in found
    assert ("added", "99-backdoor", "critical") in found
    assert ("added", "helper", "high") in found  # new setuid binary
    assert ("modified", "server.py", "medium") in found
    assert ("link", "current", "high") in found
    assert not [k for k in found if k[1] == "debug.log"]
    assert found[0][2] == "critical"  # sorted most severe first


def test_permission_changes(tree):
    before = snapshot([tree], ["*.log"])
    (tree / "app" / "server.py").chmod(0o600)
    assert kinds(tree, before) == [("permissions", "server.py", "low")]
    (tree / "app" / "server.py").chmod(0o666)
    assert kinds(tree, before) == [("permissions", "server.py", "high")]  # became world-writable


def test_removed(tree):
    before = snapshot([tree], ["*.log"])
    (tree / "app" / "server.py").unlink()
    assert ("removed", "server.py", "medium") in kinds(tree, before)


def test_baseline_signature_detects_tampering(tree, tmp_path):
    doc = build_baseline([tree], KEY)
    path = tmp_path / "base.json"
    path.write_text(json.dumps(doc))
    assert load_baseline(path, KEY)["files"]

    # an attacker updates the stored hash to hide their change
    victim = next(p for p in doc["files"] if p.endswith("passwd"))
    doc["files"][victim]["sha256"] = "0" * 64
    path.write_text(json.dumps(doc))
    with pytest.raises(TamperError):
        load_baseline(path, KEY)

    path.write_text(json.dumps(build_baseline([tree], KEY)))
    with pytest.raises(TamperError):
        load_baseline(path, b"wrong-key")


def test_cli_init_check_update_and_tamper(tree, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("FIMWATCH_KEY", KEY.decode())
    base = str(tmp_path / "b.json")
    assert main(["init", str(tree), "-b", base, "--exclude", "*.log"]) == 0
    assert oct(os.stat(base).st_mode & 0o777) == "0o600"
    assert main(["check", "-b", base]) == 0

    (tree / "etc" / "passwd").write_text("changed\n")
    report = tmp_path / "r.json"
    assert main(["check", "-b", base, "--json", str(report), "--update"]) == 1
    assert json.loads(report.read_text())["changes"][0]["severity"] == "critical"
    assert main(["check", "-b", base]) == 0  # accepted

    data = json.loads(Path(base).read_text())
    data["files"].pop(next(iter(data["files"])))
    Path(base).write_text(json.dumps(data))
    assert main(["check", "-b", base]) == 3
    assert "tampering" in capsys.readouterr().err


def test_cli_requires_a_key(tree, tmp_path, monkeypatch):
    monkeypatch.delenv("FIMWATCH_KEY", raising=False)
    with pytest.raises(SystemExit):
        main(["init", str(tree), "-b", str(tmp_path / "b.json")])


def test_cli_html_dashboard(tree, tmp_path, monkeypatch):
    monkeypatch.setenv("FIMWATCH_KEY", KEY.decode())
    baseline = tmp_path / "b.json"
    assert main(["init", str(tree), "-b", str(baseline)]) == 0
    (tree / "etc" / "sudoers.d" / "evil").write_text("www-data ALL=(ALL) NOPASSWD: ALL\n")
    report = tmp_path / "r.html"
    assert main(["check", "-b", str(baseline), "--html", str(report)]) == 1
    html = report.read_text(encoding="utf-8")
    assert "File integrity report" in html
    assert "sudoers.d/evil" in html
    assert "critical" in html


def test_html_report_escapes_paths():
    from fimwatch.html_report import Report, render

    page = render(Report(tool="fimwatch", title="t", columns=["path"], rows=[{"severity": "high", "path": "/tmp/<img src=x onerror=alert(1)>"}]))
    assert "<img src=x" not in page
