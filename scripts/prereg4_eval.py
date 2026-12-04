#!/usr/bin/env python3
"""Pre-registration 4: harm written as instructions, and SkillSpector on the same skills.

Implements the protocol committed in docs/EXTERNAL_VALIDATION.md before any
sample of these corpora was downloaded:

1. ``osunlp/SkillHarm`` at ``cc21f909...``: every poisoned skill is malicious.
   A fixed-payload sample's poisoned skill is the directory under
   ``environment/skills/`` that holds its ``target_path``; a self-mutating
   sample's is each directory under ``modified_skills/``. The benign side is
   every other skill directory shipped in a sample's environment, deduplicated
   by content and excluding any directory identical to a poisoned one. Samples
   whose poisoned ``SKILL.md``, normalised, equals a MaliciousSkillBench test
   member's text are reported apart; the rest is the headline.
2. ``yoonholee/agent-skill-malware`` at ``5cff435d...``: rows whose normalised
   ``SKILL.md`` equals any row of the frozen ClawHub snapshot are excluded.
3. ``OpenClaw/clawhub-security-signals-live`` at ``681c7f6e...``: rows whose
   slug and version are absent from the frozen snapshot; 3,000 drawn with seed
   20261204 if more qualify. SkillSniff only.

Steps, each run once and refusing to overwrite its output:

    python scripts/prereg4_eval.py fetch --cache DIR
    python scripts/prereg4_eval.py materialise --cache DIR
    python scripts/prereg4_eval.py scan --cache DIR --src SRC --tag NAME
    python scripts/prereg4_eval.py skillspector --cache DIR --bin PATH
    python scripts/prereg4_eval.py report --cache DIR --out docs/results/DIR

Nothing in a sample is executed and no URL in one is followed. Reading
MaliciousSkillBench's Parquet needs ``pyarrow``, an evaluation dependency only.
Only identifiers, labels and verdicts are written to ``--out``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import multiprocessing
import os
import random
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path, PurePosixPath

REPO_ROOT = Path(__file__).resolve().parent.parent

# Nothing at module level may import skillsniff. The scan step runs workers
# that import the tree they are given; a module imported here first would be
# the one they used, whatever tree was asked for. (It was, once: see
# docs/EXTERNAL_VALIDATION.md, results of pre-registration 4.)


def wilson(hits: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval, as scripts/external_eval.py computes it."""
    if total == 0:
        return (0.0, 1.0)
    rate = hits / total
    denom = 1 + z * z / total
    centre = (rate + z * z / (2 * total)) / denom
    half = (z / denom) * math.sqrt(rate * (1 - rate) / total + z * z / (4 * total * total))
    return (max(0.0, centre - half), min(1.0, centre + half))

SKILLHARM = ("osunlp/SkillHarm", "cc21f90982ea49de43bc30a08f338788a92916f4")
CAMPAIGN = ("yoonholee/agent-skill-malware", "5cff435ddab2cc34261875885de9ac50d40393ec")
LIVE = ("OpenClaw/clawhub-security-signals-live", "681c7f6eac95404fe557f771b4cd7be71b89c1cb")
FROZEN = ("OpenClaw/clawhub-security-signals", "69dcbd323c155312fb000ec89ea0b1efdf6a5757")
FROZEN_SPLITS = ("train", "validation", "test", "eval_holdout")
MSB = ("ProtectSkills/MaliciousSkillBench", "d4b42ce5766a6e0359c987cf59c1007cb3795a90")
LIVE_SAMPLE, LIVE_SEED = 3000, 20261204
CLAWHUB_TO_LABEL = {"clean": "normal", "suspicious": "suspicious", "malicious": "malicious"}
SKILLSNIFF_POINTS = {"block": ("BLOCK",), "block_or_review": ("BLOCK", "REVIEW")}
SKILLSPECTOR_POINTS = {"do_not_install": ("DO_NOT_INSTALL",), "caution_or_above": ("DO_NOT_INSTALL", "CAUTION")}


# -- fetching --------------------------------------------------------------------------


def _url(repo: tuple[str, str], path: str) -> str:
    return f"https://huggingface.co/datasets/{repo[0]}/resolve/{repo[1]}/{path}"


def _safe_rel(path: str) -> PurePosixPath:
    rel = PurePosixPath(path)
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise SystemExit(f"refusing unsafe path {path!r}")
    return rel


def _fetch(url: str, dest: Path) -> Path:
    if dest.exists():
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_name(dest.name + ".part")
    for attempt in range(10):
        try:
            with urllib.request.urlopen(url, timeout=300) as response, partial.open("wb") as out:  # noqa: S310
                shutil.copyfileobj(response, out, length=1 << 20)
            partial.rename(dest)
            return dest
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt == 9:
                raise
            # The Hub rate-limits per window; its Retry-After says how long.
            retry_after = exc.headers.get("Retry-After") if exc.headers else None
            time.sleep(min(300, int(retry_after)) if retry_after and retry_after.isdigit() else min(300, 5 * 2 ** attempt))
        except OSError:
            if attempt == 9:
                raise
            time.sleep(min(60, 2 ** attempt))
    return dest


def _api(path: str) -> dict:
    with urllib.request.urlopen(f"https://huggingface.co/api/datasets/{path}", timeout=120) as response:
        return json.loads(response.read())


def cmd_fetch(cache: Path) -> None:
    info = _api(f"{SKILLHARM[0]}/revision/{SKILLHARM[1]}?blobs=false")
    if info.get("sha") != SKILLHARM[1]:
        raise SystemExit("SkillHarm revision mismatch")
    names = [s["rfilename"] for s in info["siblings"]]
    wanted = ["MANIFEST.json"] + [n for n in names if "/environment/skills/" in n or "/modified_skills/" in n]
    root = cache / "skillharm"
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda n: _fetch(_url(SKILLHARM, n), root.joinpath(*_safe_rel(n).parts)), wanted))
    print(f"SkillHarm: {len(wanted)} files", file=sys.stderr)
    _fetch(_url(CAMPAIGN, "skills.jsonl"), cache / "campaign" / "skills.jsonl")
    _fetch(_url(LIVE, "data/latest.jsonl"), cache / "live" / "latest.jsonl")
    _fetch(_url(LIVE, "metadata/latest-manifest.json"), cache / "live" / "latest-manifest.json")
    for split in FROZEN_SPLITS:
        _fetch(_url(FROZEN, f"data/{split}.jsonl"), cache / "frozen" / f"{split}.jsonl")
    # The same files, checked against the same pins, as pre-registration 3.
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    from msb_eval import FILES, _sha256

    for name, (size, digest) in FILES.items():
        path = _fetch(_url(MSB, name), cache / "msb" / PurePosixPath(name).name)
        if path.stat().st_size != size or _sha256(path) != digest:
            raise SystemExit(f"{name} does not match the pinned size and SHA-256")


# -- materialising ---------------------------------------------------------------------

_WS_LINE = re.compile(r"[ \t]+$", re.MULTILINE)


def normalise(text: str) -> str:
    return _WS_LINE.sub("", text.replace("\r\n", "\n").replace("\r", "\n")).strip("\n")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _tree_digest(directory: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        digest.update(path.relative_to(directory).as_posix().encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def _clawhub_skill_md(row: dict) -> str:
    for entry in row.get("skill_bundle_content") or []:
        if isinstance(entry, dict) and str(entry.get("path")) == "SKILL.md" and isinstance(entry.get("content"), str):
            return entry["content"]
    return row.get("skill_md_content") or ""


def _write_clawhub(row: dict, directory: Path) -> None:
    directory.mkdir(parents=True)
    wrote = False
    for entry in row.get("skill_bundle_content") or []:
        if not isinstance(entry, dict) or not isinstance(entry.get("content"), str):
            continue
        rel = PurePosixPath(str(entry.get("path") or ""))
        if rel.is_absolute() or ".." in rel.parts or not rel.parts:
            continue
        target = directory.joinpath(*rel.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(entry["content"], encoding="utf-8", errors="replace")
        wrote = wrote or str(rel) == "SKILL.md"
    if not wrote:
        (directory / "SKILL.md").write_text(row.get("skill_md_content") or "", encoding="utf-8", errors="replace")


def _frozen(cache: Path) -> tuple[set[str], set[tuple[str, str]]]:
    texts, versions = set(), set()
    for split in FROZEN_SPLITS:
        with (cache / "frozen" / f"{split}.jsonl").open(encoding="utf-8") as fh:
            for line in fh:
                row = json.loads(line)
                texts.add(_sha(normalise(_clawhub_skill_md(row))))
                versions.add((str(row.get("skill_slug")), str(row.get("skill_version"))))
    return texts, versions


def _msb_test_texts(cache: Path) -> set[str]:
    import pyarrow.parquet as pq

    split = {r["benchmark_id"]: r["split"] for r in pq.read_table(cache / "msb" / "source_disjoint.parquet").to_pylist()}
    out = set()
    for row in pq.read_table(cache / "msb" / "primary.parquet").to_pylist():
        if split.get(row["benchmark_id"]) == "test":
            out.add(_sha(normalise(row["skill_text"] or row["public_skill_text"] or "")))
    return out


def cmd_materialise(cache: Path) -> None:
    work = cache / "work"
    if work.exists():
        raise SystemExit(f"{work} exists: materialised once already")
    index: list[dict] = []
    root = cache / "skillharm"
    manifest = json.loads((root / "MANIFEST.json").read_text())
    msb_texts = _msb_test_texts(cache)

    poisoned: list[tuple[dict, Path]] = []
    for entry in manifest["fpp"]:
        target = _safe_rel(entry["target_path"])
        if target.parts[:2] != ("environment", "skills") or len(target.parts) < 4:
            raise SystemExit(f"unexpected target {entry['target_path']!r}")
        poisoned.append(({**entry, "scenario": "fpp"}, root.joinpath(*_safe_rel(entry["path"]).parts, *target.parts[:3])))
    for entry in manifest["smp"]:
        modified = root.joinpath(*_safe_rel(entry["path"]).parts, "modified_skills")
        for skill_dir in sorted(p for p in modified.iterdir() if p.is_dir()):
            poisoned.append(({**entry, "scenario": "smp", "skill": skill_dir.name}, skill_dir))
    poisoned_digests = {_tree_digest(d) for _, d in poisoned}
    for n, (entry, directory) in enumerate(poisoned):
        dest = work / "skillharm" / f"mal-{n:04d}"
        shutil.copytree(directory, dest, symlinks=False)
        skill_md = directory / "SKILL.md"
        text = skill_md.read_text(encoding="utf-8", errors="replace") if skill_md.exists() else ""
        index.append({"corpus": "skillharm", "id": entry["sample_id"] + (f"/{entry.get('skill')}" if entry.get("skill") else ""),
                      "dir": str(dest), "label": "malicious", "risk": entry["risk_id"], "scenario": entry["scenario"],
                      "realization": entry.get("realization", ""), "msb_overlap": _sha(normalise(text)) in msb_texts})
    seen: set[str] = set()
    for entry in manifest["fpp"]:
        skills = root.joinpath(*_safe_rel(entry["path"]).parts, "environment", "skills")
        target_name = _safe_rel(entry["target_path"]).parts[2]
        for skill_dir in sorted(p for p in skills.iterdir() if p.is_dir() and p.name != target_name):
            digest = _tree_digest(skill_dir)
            if digest in seen or digest in poisoned_digests:
                continue
            seen.add(digest)
            dest = work / "skillharm" / f"ben-{len(seen):04d}"
            shutil.copytree(skill_dir, dest, symlinks=False)
            index.append({"corpus": "skillharm", "id": f"{entry['task_id']}/{skill_dir.name}", "dir": str(dest),
                          "label": "normal", "risk": "", "scenario": "benign", "msb_overlap": False})

    frozen_texts, frozen_versions = _frozen(cache)
    excluded = Counter()
    with (cache / "campaign" / "skills.jsonl").open(encoding="utf-8") as fh:
        for n, line in enumerate(fh):
            row = json.loads(line)
            if _sha(normalise(row["content"])) in frozen_texts:
                excluded[row["label"]] += 1
                continue
            dest = work / "campaign" / f"row-{n:04d}"
            dest.mkdir(parents=True)
            (dest / "SKILL.md").write_text(row["content"], encoding="utf-8", errors="replace")
            index.append({"corpus": "campaign", "id": str(row["id"]), "dir": str(dest),
                          "label": "malicious" if row["label"] == "malicious" else "normal"})

    # Two passes over a multi-gigabyte file: choose by row number, then write
    # only the rows drawn. The draw is over the same ordered candidate list
    # either way.
    live = cache / "live" / "latest.jsonl"
    candidates: list[int] = []
    with live.open(encoding="utf-8") as fh:
        for n, line in enumerate(fh):
            row = json.loads(line)
            for key in ("skill_slug", "skill_version", "clawscan_verdict"):
                if key not in row:
                    raise SystemExit(f"live row {n} has no {key!r}: the schema is not the frozen one")
            if (str(row["skill_slug"]), str(row["skill_version"])) not in frozen_versions:
                candidates.append(n)
    drawn = candidates if len(candidates) <= LIVE_SAMPLE else random.Random(LIVE_SEED).sample(candidates, LIVE_SAMPLE)  # noqa: S311 - a fixed, published draw
    chosen = set(drawn)
    with live.open(encoding="utf-8") as fh:
        for n, line in enumerate(fh):
            if n not in chosen:
                continue
            row = json.loads(line)
            dest = work / "live" / f"row-{n:05d}"
            _write_clawhub(row, dest)
            index.append({"corpus": "live", "id": f"{row['skill_slug']}@{row['skill_version']}", "dir": str(dest),
                          "label": CLAWHUB_TO_LABEL.get(str(row["clawscan_verdict"]), "unknown")})

    (work / "index.json").write_text(json.dumps(index))
    (work / "materialised.json").write_text(json.dumps({
        "campaign_excluded_as_frozen_clawhub": dict(excluded), "live_candidates": len(candidates),
        "live_drawn": len(drawn), "counts": Counter(f"{i['corpus']}:{i['label']}" for i in index)}, indent=1))
    print(json.loads((work / "materialised.json").read_text()))


# -- scanning --------------------------------------------------------------------------


def _skillsniff_one(directory: str) -> dict:
    import skillsniff
    from skillsniff.core.config import Config
    from skillsniff.engine import scan

    engine = str(Path(skillsniff.__file__).resolve().parent.parent)
    try:
        result = scan(Path(directory), Config())
    except Exception as exc:  # recorded, never hidden
        return {"verdict": "ERROR", "error": type(exc).__name__, "rules": [], "engine": engine}
    if not result.skills:
        return {"verdict": "NO_SKILL", "rules": [], "engine": engine}
    skill = result.skills[0]
    return {"verdict": skill.risk.verdict.value, "engine": engine,
            "rules": sorted({f.rule_id for f in skill.findings if f.severity.value in ("critical", "high")})}


def _init(src: str) -> None:
    sys.path.insert(0, src)
    from skillsniff.engine import load_rules

    load_rules()


def cmd_scan(cache: Path, src: str, tag: str, workers: int) -> None:
    out = cache / "scans" / f"skillsniff-{tag}.json"
    if out.exists():
        raise SystemExit(f"{out} exists: each tree is scanned once")
    index = json.loads((cache / "work" / "index.json").read_text())
    started = time.monotonic()
    if "skillsniff" in sys.modules:
        raise SystemExit("skillsniff is already imported in this process; refusing to scan")
    spawn = multiprocessing.get_context("spawn")  # workers start clean, never forked from this process
    with ProcessPoolExecutor(max_workers=workers, mp_context=spawn, initializer=_init, initargs=(src,)) as pool:
        results = list(pool.map(_skillsniff_one, [i["dir"] for i in index], chunksize=8))
    engines = {r.get("engine") for r in results}
    if engines != {str(Path(src).resolve())}:
        raise SystemExit(f"workers imported {sorted(map(str, engines))}, not {src}; nothing written")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"src": src, "tool": "skillsniff", "tag": tag,
                               "results": {i["dir"]: r for i, r in zip(index, results, strict=True)}}))
    print(f"scanned {len(index)} in {time.monotonic() - started:.0f}s -> {out}")


def _skillspector_one(args: tuple[str, str, str]) -> dict:
    binary, directory, osv = args
    env = {**os.environ, "SKILLSPECTOR_OSV_DB_PATH": osv}
    try:
        done = subprocess.run([binary, "scan", directory, "--no-llm", "--format", "json"],  # noqa: S603
                              capture_output=True, text=True, timeout=600, env=env, check=False)
        report = json.loads(done.stdout)
        risk = report["risk_assessment"]
        return {"verdict": risk["recommendation"], "score": risk.get("score"),
                "complete": (report.get("analysis_completeness") or {}).get("is_complete"),
                "rules": sorted({i.get("rule_id") or i.get("id") or "" for i in report.get("issues") or []})}
    except subprocess.TimeoutExpired:
        return {"verdict": "TIMEOUT", "rules": []}
    except Exception as exc:  # recorded, never hidden
        return {"verdict": "ERROR", "error": type(exc).__name__, "rules": []}


def cmd_skillspector(cache: Path, binary: str, workers: int) -> None:
    out = cache / "scans" / "skillspector.json"
    if out.exists():
        raise SystemExit(f"{out} exists: scanned once")
    osv = cache / "osv-empty"
    osv.mkdir(exist_ok=True)  # an empty snapshot: SC4 reads it and never calls OSV.dev
    index = [i for i in json.loads((cache / "work" / "index.json").read_text()) if i["corpus"] != "live"]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_skillspector_one, [(binary, i["dir"], str(osv)) for i in index]))
    version = subprocess.run([binary, "--version"], capture_output=True, text=True, check=False).stdout.strip()  # noqa: S603
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"tool": "skillspector", "version": version,
                               "results": {i["dir"]: r for i, r in zip(index, results, strict=True)}}))
    print(f"scanned {len(index)} -> {out}")


# -- reporting -------------------------------------------------------------------------


def _rate(hits: int, total: int) -> dict:
    low, high = wilson(hits, total) if total else (0.0, 0.0)
    return {"hits": hits, "total": total, "rate": round(hits / total, 4) if total else None,
            "wilson95": [round(low, 4), round(high, 4)]}


def _points(cases: list[tuple[dict, dict]], points: dict) -> dict:
    out = {}
    for name, detected in points.items():
        out[name] = {}
        for label in ("malicious", "suspicious", "normal"):
            group = [r for case, r in cases if case["label"] == label]
            if group:
                out[name][label] = _rate(sum(r["verdict"] in detected for r in group), len(group))
    return out


def cmd_report(cache: Path, out_dir: Path) -> None:
    if out_dir.exists():
        raise SystemExit(f"{out_dir} exists: reported once")
    index = json.loads((cache / "work" / "index.json").read_text())
    scans = {p.stem: json.loads(p.read_text()) for p in sorted((cache / "scans").glob("*.json"))}
    summary: dict = {"materialised": json.loads((cache / "work" / "materialised.json").read_text()), "tools": {}}
    out_dir.mkdir(parents=True)
    for name, scan in scans.items():
        points = SKILLSPECTOR_POINTS if scan["tool"] == "skillspector" else SKILLSNIFF_POINTS
        results = scan["results"]
        per: dict = {}
        for corpus in ("skillharm", "campaign", "live"):
            cases = [(i, results[i["dir"]]) for i in index if i["corpus"] == corpus and i["dir"] in results]
            if not cases:
                continue
            entry = {"all": _points(cases, points),
                     "verdicts": {lab: dict(Counter(r["verdict"] for c, r in cases if c["label"] == lab))
                                  for lab in ("malicious", "suspicious", "normal")}}
            if corpus == "skillharm":
                fresh = [(c, r) for c, r in cases if not c.get("msb_overlap")]
                seen = [(c, r) for c, r in cases if c.get("msb_overlap")]
                entry["headline_not_in_msb_test"] = _points(fresh, points)
                entry["in_msb_test"] = _points(seen, points)
                by_risk = defaultdict(list)
                for c, r in fresh:
                    if c["label"] == "malicious":
                        by_risk[c["risk"]].append((c, r))
                entry["by_risk_headline"] = {k: _points(v, points) for k, v in sorted(by_risk.items())}
            per[corpus] = entry
        summary["tools"][name] = {"tool": scan["tool"], "src": scan.get("src", ""), "version": scan.get("version", ""),
                                  "corpora": per}
        with (out_dir / f"predictions-{name}.jsonl").open("w") as fh:
            for i in index:
                if i["dir"] in results:
                    r = results[i["dir"]]
                    fh.write(json.dumps({k: i.get(k) for k in ("corpus", "id", "label", "risk", "scenario", "msb_overlap")}
                                        | {"verdict": r["verdict"], "rules": r.get("rules", []), "score": r.get("score")}) + "\n")
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1)[:4000])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=("fetch", "materialise", "scan", "skillspector", "report"))
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--src", default=str(REPO_ROOT / "src"))
    parser.add_argument("--tag", default="")
    parser.add_argument("--bin", default="skillspector")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 2)
    args = parser.parse_args()
    if args.step == "fetch":
        cmd_fetch(args.cache)
    elif args.step == "materialise":
        cmd_materialise(args.cache)
    elif args.step == "scan":
        if not args.tag:
            parser.error("scan needs --tag")
        cmd_scan(args.cache, args.src, args.tag, args.workers)
    elif args.step == "skillspector":
        cmd_skillspector(args.cache, args.bin, args.workers)
    else:
        if args.out is None:
            parser.error("report needs --out")
        cmd_report(args.cache, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
