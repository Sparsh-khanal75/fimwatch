"""HTML dashboard for a fimwatch check."""

from __future__ import annotations

from collections import Counter
from pathlib import PurePosixPath

from .core import Change
from .html_report import Report, write


def _area(path: str, roots: list[str]) -> str:
    for root in sorted(roots, key=len, reverse=True):
        if path.startswith(root.rstrip("/") + "/"):
            rel = PurePosixPath(path[len(root.rstrip("/")) + 1 :])
            return str(PurePosixPath(PurePosixPath(root).name) / rel.parent) if rel.parent != PurePosixPath(".") else PurePosixPath(root).name
    return str(PurePosixPath(path).parent)


def build(changes: list[Change], checked: int, baseline: dict, baseline_path: str) -> Report:
    sev = Counter(c.severity for c in changes)
    risky = sum("setuid" in c.detail or "world-writable" in c.detail for c in changes)
    return Report(
        tool="fimwatch",
        title="File integrity report",
        subtitle="Changes since the last trusted, HMAC-signed baseline",
        meta={"baseline": baseline_path, "baseline created": baseline.get("created", "?"), "roots": ", ".join(baseline.get("roots", []))},
        kpis=[
            ("files checked", checked, "acc"),
            ("changes", len(changes), "warn" if changes else "good"),
            ("critical paths touched", sev["critical"], "bad" if sev["critical"] else "good"),
            ("new files", sum(c.kind == "added" for c in changes), "warn"),
            ("setuid / world-writable", risky, "bad" if risky else "good"),
        ],
        charts=[
            ("Changes by type", Counter(c.kind for c in changes).most_common()),
            ("Changes by directory", Counter(_area(c.path, baseline.get("roots", [])) for c in changes).most_common(8)),
        ],
        columns=["kind", "path", "detail"],
        rows=[{"severity": c.severity, "kind": c.kind, "path": c.path, "detail": c.detail} for c in changes],
        empty_message="No changes — everything matches the signed baseline.",
    )


def write_dashboard(changes: list[Change], checked: int, baseline: dict, baseline_path: str, path: str) -> None:
    write(build(changes, checked, baseline, baseline_path), path)
