"""Approvals: which skills, at which exact content, a person has reviewed and accepted.

A lockfile answers "has this one skill changed?" and by default sits inside the
skill it describes, where whoever replaces the skill can replace it too. An
approvals file answers the question an organisation has before an agent loads
anything: is every skill here one that somebody approved, at the version they
approved? It lives outside the skills it covers, so changing a skill and
changing its approval are separate, reviewable edits.

Two things are recorded for each skill, because they answer different questions:

* the lock document (:func:`build_lock`): the analysed view — the files the
  scanner reads, capabilities, external hosts, verdict — so that a change can
  be *described*;
* a digest over every file in the directory, including what scanning excludes
  (``node_modules``, ``.venv``) and files over the size limit, so that a change
  cannot hide in what the scanner does not read.

A skill is ``approved`` only while that digest matches. Nothing here executes
anything, and an approval is a record of a person's decision, not a claim that
the skill is safe.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from skillsniff.core.config import Config
from skillsniff.core.errors import UsageError
from skillsniff.core.limits import Budget
from skillsniff.model.skill import discover_skills
from skillsniff.provenance.lock import build_lock
from skillsniff.provenance.verify import Change, compare_locks

APPROVALS_VERSION = "1"
DEFAULT_APPROVALS_NAME = "skillsniff-approved.json"
#: Verdicts that are not recorded as approved without an explicit override.
RISKY_VERDICTS = frozenset({"BLOCK", "INCONCLUSIVE"})
#: Git's own bookkeeping changes on every fetch and is not skill content.
_TREE_SKIP = frozenset({".git"})
_CHUNK = 1 << 20


# -- the whole-directory digest -------------------------------------------------------


def _file_token(path: str) -> str:
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(_CHUNK), b""):
                digest.update(block)
    except OSError:
        return "unreadable"
    return "file:" + digest.hexdigest()


def tree_entries(root: Path) -> list[tuple[str, str]]:
    """``(relative path, content token)`` for everything under ``root``, sorted.

    Symlinks are recorded by their target and never followed, so a link that is
    re-pointed changes the digest and a link out of the skill reads nothing.
    """
    out: list[tuple[str, str]] = []
    stack = [str(root)]
    prefix = len(str(root)) + 1
    while stack:
        directory = stack.pop()
        try:
            with os.scandir(directory) as scan:
                entries = list(scan)
        except OSError:
            out.append((directory[prefix:].replace(os.sep, "/"), "unreadable"))
            continue
        for entry in entries:
            relative = entry.path[prefix:].replace(os.sep, "/")
            if entry.is_symlink():
                try:
                    out.append((relative, "link:" + os.readlink(entry.path)))
                except OSError:
                    out.append((relative, "unreadable"))
            elif entry.is_dir(follow_symlinks=False):
                if entry.name not in _TREE_SKIP:
                    stack.append(entry.path)
            elif entry.is_file(follow_symlinks=False):
                out.append((relative, _file_token(entry.path)))
            else:
                out.append((relative, "special"))
    out.sort()
    return out


def _digest(entries: list[tuple[str, str]]) -> str:
    digest = hashlib.sha256()
    for relative, token in entries:
        digest.update(f"{relative}\0{token}\n".encode("utf-8", "surrogateescape"))
    return digest.hexdigest()


def tree_record(entries: list[tuple[str, str]], analysed: set[str]) -> dict[str, Any]:
    """The digest of the whole directory, and one per top-level name for what analysis skips."""
    groups: dict[str, list[tuple[str, str]]] = {}
    for relative, token in entries:
        if relative not in analysed:
            top = relative.split("/", 1)[0] if "/" in relative else "."
            groups.setdefault(top, []).append((relative, token))
    return {
        "sha256": _digest(entries),
        "entries": len(entries),
        "outside_analysis": {name: _digest(members) for name, members in sorted(groups.items())},
    }


# -- the approvals file -----------------------------------------------------------------


def read_approvals(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"approvals_version": APPROVALS_VERSION, "skills": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise UsageError(f"cannot read approvals file {path}: {exc}") from exc
    except ValueError as exc:
        raise UsageError(f"approvals file {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("skills"), dict):
        raise UsageError(f"{path} does not look like a SkillSniff approvals file")
    if str(data.get("approvals_version")) != APPROVALS_VERSION:
        raise UsageError(
            f"approvals file version {data.get('approvals_version')!r} is not supported by this "
            f"build (expected {APPROVALS_VERSION})"
        )
    return data


def write_approvals(path: Path, data: dict[str, Any]) -> None:
    """Write atomically, keys sorted, so a diff of the file shows exactly what changed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"approvals_version": APPROVALS_VERSION, "skills": dict(sorted(data["skills"].items()))}
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def skill_key(skill_root: Path, approvals_path: Path) -> str:
    """How a skill is named in the approvals file: its path relative to that file."""
    relative = os.path.relpath(skill_root.resolve(), approvals_path.resolve().parent)
    return relative.replace(os.sep, "/")


# -- approving ---------------------------------------------------------------------------


@dataclass
class ApprovalOutcome:
    key: str
    verdict: str
    approved: bool
    reason: str = ""


def approve(
    skill_root: Path,
    approvals_path: Path,
    config: Config | None = None,
    *,
    by: str = "",
    note: str = "",
    accept_risk: bool = False,
) -> ApprovalOutcome:
    """Record the skill at ``skill_root``, exactly as it is now, as approved."""
    config = config or Config()
    lock = build_lock(skill_root, config)
    verdict = str(lock["assessment"]["verdict"])
    key = skill_key(skill_root, approvals_path)
    if verdict in RISKY_VERDICTS and not accept_risk:
        return ApprovalOutcome(
            key, verdict, False,
            f"its verdict is {verdict}; review the findings, and pass --accept-risk to record "
            "the approval anyway",
        )
    analysed = {str(f["path"]) for f in lock["files"]}
    approvals = read_approvals(approvals_path)
    approvals["skills"][key] = {
        "approved_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "approved_by": by,
        "note": note,
        "verdict_at_approval": verdict,
        "risk_accepted": verdict in RISKY_VERDICTS,
        "tree": tree_record(tree_entries(skill_root), analysed),
        "lock": lock,
    }
    write_approvals(approvals_path, approvals)
    return ApprovalOutcome(key, verdict, True)


# -- guarding ----------------------------------------------------------------------------


@dataclass
class SkillStatus:
    key: str
    name: str
    path: str
    #: ``approved`` (identical to what was approved), ``changed`` or ``unapproved``.
    state: str
    verdict: str = ""
    approved_at: str = ""
    approved_by: str = ""
    changes: list[Change] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "name": self.name,
            "path": self.path,
            "state": self.state,
            "verdict": self.verdict,
            **({"approved_at": self.approved_at} if self.approved_at else {}),
            **({"approved_by": self.approved_by} if self.approved_by else {}),
            "changes": [c.as_dict() for c in self.changes],
        }


@dataclass
class GuardReport:
    approvals: str
    skills: list[SkillStatus] = field(default_factory=list)
    #: Approved skills under the checked roots that are no longer there.
    missing: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(skill.state == "approved" for skill in self.skills)

    def counts(self) -> dict[str, int]:
        out = {"approved": 0, "changed": 0, "unapproved": 0}
        for skill in self.skills:
            out[skill.state] += 1
        return out

    def as_dict(self) -> dict[str, Any]:
        return {
            "approvals": self.approvals,
            "ok": self.ok,
            "counts": self.counts(),
            "skills": [s.as_dict() for s in self.skills],
            "missing": list(self.missing),
        }


def check_skill(
    skill_root: Path, approvals: dict[str, Any], approvals_path: Path, config: Config | None = None
) -> SkillStatus:
    """One skill's standing. An unchanged, approved skill is only hashed, never re-analysed."""
    config = config or Config()
    key = skill_key(skill_root, approvals_path)
    record = approvals["skills"].get(key)
    if not isinstance(record, dict) or not isinstance(record.get("lock"), dict):
        lock = build_lock(skill_root, config)
        return SkillStatus(key, skill_root.name, str(skill_root), "unapproved",
                           verdict=str(lock["assessment"]["verdict"]))

    recorded_tree = record.get("tree") or {}
    status = SkillStatus(
        key, skill_root.name, str(skill_root), "approved",
        verdict=str(record.get("verdict_at_approval", "")),
        approved_at=str(record.get("approved_at", "")),
        approved_by=str(record.get("approved_by", "")),
    )
    entries = tree_entries(skill_root)
    if _digest(entries) == recorded_tree.get("sha256"):
        return status

    status.state = "changed"
    current = build_lock(skill_root, config)
    status.verdict = str(current["assessment"]["verdict"])
    status.changes = list(compare_locks(record["lock"], current, skill_root.name).changes)
    now = tree_record(entries, {str(f["path"]) for f in current["files"]})["outside_analysis"]
    before = recorded_tree.get("outside_analysis") or {}
    for name in sorted(set(now) | set(before)):
        if now.get(name) != before.get(name):
            where = "the skill's top level" if name == "." else f"{name}/"
            status.changes.append(Change(
                kind="unanalysed-changed",
                detail=f"files the scanner does not read changed in {where}",
                severity="high",
                after=name,
            ))
    if not status.changes:
        status.changes.append(Change(
            kind="content-changed",
            detail="the directory's contents differ from the approved version",
            severity="medium",
        ))
    return status


def guard(roots: list[Path], approvals_path: Path, config: Config | None = None) -> GuardReport:
    """The standing of every skill at or under each of ``roots``."""
    config = config or Config()
    approvals = read_approvals(approvals_path)
    report = GuardReport(approvals=str(approvals_path))
    seen: set[str] = set()
    for root in roots:
        if not root.exists():
            continue
        found = discover_skills(root, Budget(limits=config.limits), excludes=config.exclude,
                                expand_archives=False)
        for skill in found:
            status = check_skill(skill.root, approvals, approvals_path, config)
            if status.key not in seen:
                seen.add(status.key)
                report.skills.append(status)
    base = approvals_path.resolve().parent
    resolved_roots = [root.resolve() for root in roots]
    for key in approvals["skills"]:
        location = (base / key).resolve()
        covered = any(location == root or root in location.parents for root in resolved_roots)
        if covered and key not in seen:
            report.missing.append(key)
    report.skills.sort(key=lambda s: ({"changed": 0, "unapproved": 1, "approved": 2}[s.state], s.key))
    return report
