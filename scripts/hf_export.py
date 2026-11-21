#!/usr/bin/env python3
"""Build the tree published as this project's Hugging Face Space.

A Space wants two things at its root that the repository does not have: a
README whose first lines are the Space's configuration, and an ``index.html``
to serve. Everything else is the committed tree, unchanged. This writes that
tree to a directory and uploads nothing:

    python scripts/hf_export.py /path/to/empty/dir

Only committed files are exported (``git archive HEAD``), so what is published
is exactly a commit, and the commit is recorded in the exported README.
"""

from __future__ import annotations

import io
import subprocess
import sys
import tarfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FRONT_MATTER = """---
title: SkillSniff
emoji: 🔎
colorFrom: gray
colorTo: blue
sdk: static
pinned: false
license: mit
short_description: Security, trust and capability analysis for agent skills
---

"""


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(sys.argv[1])
    if out.exists() and any(out.iterdir()):
        print(f"{out} is not empty; refusing to export into it", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT,  # noqa: S607
                            capture_output=True, text=True, check=True).stdout.strip()
    archive = subprocess.run(["git", "archive", "--format=tar", "HEAD"], cwd=REPO_ROOT,  # noqa: S607
                             capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(out, filter="data")
    readme = out / "README.md"
    note = f"<!-- Exported from commit {commit} by scripts/hf_export.py -->\n\n"
    readme.write_text(FRONT_MATTER + note + readme.read_text(encoding="utf-8"), encoding="utf-8")
    (out / "index.html").write_bytes((out / "huggingface" / "index.html").read_bytes())
    count = sum(1 for p in out.rglob("*") if p.is_file())
    print(f"exported {count} files from {commit[:12]} to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
