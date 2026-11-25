"""Snapshot, sign, verify and compare file state."""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import os
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

FORMAT = "fimwatch/1"
CHUNK = 1 << 20

# Changes here are what attackers touch for persistence or privilege escalation (MITRE T1098, T1136, T1543, T1546, T1548).
CRITICAL_GLOBS = [
    "*/etc/passwd",
    "*/etc/shadow",
    "*/etc/group",
    "*/etc/sudoers",
    "*/etc/sudoers.d/*",
    "*/.ssh/authorized_keys",
    "*/etc/ssh/sshd_config",
    "*/etc/crontab",
    "*/etc/cron.*/*",
    "*/var/spool/cron/*",
    "*/etc/systemd/system/*",
    "*/etc/ld.so.preload",
    "*/etc/pam.d/*",
    "*/.bashrc",
    "*/.profile",
    "*/etc/rc.local",
]


class TamperError(Exception):
    """The baseline's signature doesn't match: someone edited it, or the key is wrong."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def file_state(path: Path) -> dict:
    st = os.lstat(path)
    entry = {"mode": stat.filemode(st.st_mode), "uid": st.st_uid, "gid": st.st_gid, "size": st.st_size}
    if stat.S_ISLNK(st.st_mode):
        entry["link"] = os.readlink(path)
    elif stat.S_ISREG(st.st_mode):
        entry["sha256"] = sha256_file(path)
    return entry


def snapshot(roots: list[Path], exclude: list[str] | None = None) -> dict[str, dict]:
    exclude = exclude or []
    files: dict[str, dict] = {}

    def skip(p: str) -> bool:
        return any(fnmatch.fnmatch(p, g) or fnmatch.fnmatch(os.path.basename(p), g) for g in exclude)

    for root in roots:
        root = root.resolve()
        if root.is_file() or root.is_symlink():
            files[str(root)] = file_state(root)
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if not skip(os.path.join(dirpath, d)))
            for name in sorted(filenames) + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
                p = os.path.join(dirpath, name)
                if skip(p):
                    continue
                try:
                    files[p] = file_state(Path(p))
                except (PermissionError, FileNotFoundError):
                    files[p] = {"error": "unreadable"}
    return files


def _canonical(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def sign(body: dict, key: bytes) -> str:
    return hmac.new(key, _canonical(body), hashlib.sha256).hexdigest()


def build_baseline(roots: list[Path], key: bytes, exclude: list[str] | None = None) -> dict:
    body = {
        "format": FORMAT,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "roots": [str(r.resolve()) for r in roots],
        "exclude": exclude or [],
        "files": snapshot(roots, exclude),
    }
    return {**body, "hmac": sign(body, key)}


def load_baseline(path: Path, key: bytes) -> dict:
    doc = json.loads(path.read_text())
    mac = doc.pop("hmac", None)
    if doc.get("format") != FORMAT or not mac or not hmac.compare_digest(mac, sign(doc, key)):
        raise TamperError(f"{path}: signature check failed - the baseline was modified or the key is wrong")
    return doc


@dataclass
class Change:
    kind: str  # added | removed | modified | permissions | ownership | link
    path: str
    severity: str
    detail: str
    before: dict = field(default_factory=dict)
    after: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"kind": self.kind, "path": self.path, "severity": self.severity, "detail": self.detail}


def _risky_mode(mode: str) -> str | None:
    if mode[0] == "-" and ("s" in (mode[3], mode[6]) or "S" in (mode[3], mode[6])):
        return "setuid/setgid bit"
    if mode[8] == "w" and mode[0] != "l":
        return "world-writable"
    return None


def _severity(path: str, base: str) -> str:
    return "critical" if any(fnmatch.fnmatch(path, g) for g in CRITICAL_GLOBS) else base


def compare(before: dict[str, dict], after: dict[str, dict]) -> list[Change]:
    changes: list[Change] = []
    for p in sorted(after.keys() - before.keys()):
        risky = _risky_mode(after[p].get("mode", "----------"))
        sev = "high" if risky else "medium"
        changes.append(Change("added", p, _severity(p, sev), "new file" + (f" ({risky})" if risky else ""), {}, after[p]))
    for p in sorted(before.keys() - after.keys()):
        changes.append(Change("removed", p, _severity(p, "medium"), "file deleted", before[p], {}))
    for p in sorted(before.keys() & after.keys()):
        b, a = before[p], after[p]
        if b.get("sha256") != a.get("sha256"):
            changes.append(Change("modified", p, _severity(p, "medium"), f"content changed ({b.get('size')} -> {a.get('size')} bytes)", b, a))
        if b.get("link") != a.get("link"):
            changes.append(Change("link", p, _severity(p, "high"), f"symlink now points to {a.get('link')} (was {b.get('link')})", b, a))
        if b.get("mode") != a.get("mode"):
            risky = _risky_mode(a.get("mode", "----------"))
            sev = "high" if risky and not _risky_mode(b.get("mode", "----------")) else "low"
            changes.append(Change("permissions", p, _severity(p, sev), f"{b.get('mode')} -> {a.get('mode')}" + (f" ({risky})" if risky else ""), b, a))
        if (b.get("uid"), b.get("gid")) != (a.get("uid"), a.get("gid")):
            changes.append(Change("ownership", p, _severity(p, "medium"), f"uid:gid {b.get('uid')}:{b.get('gid')} -> {a.get('uid')}:{a.get('gid')}", b, a))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(changes, key=lambda c: (order[c.severity], c.path))
