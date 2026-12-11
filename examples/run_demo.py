#!/usr/bin/env python3
"""60-second SDDA demo: lock a spec, audit real rows, check the provenance report.

Everything runs in a throwaway directory with its own git repo, so nothing is
written to this repo and no data of yours is touched. Standard library only,
no network, no API key, no approvals.

The sample CSV carries one planted defect (order_id A-1013 is exported twice).
The audit is expected to find exactly that one defect and nothing else; the
script exits non-zero if the lock, the audit, the footer, or the chain
disagrees.

    python examples/run_demo.py            # temp workdir, removed on success
    python examples/run_demo.py --keep     # keep it and print the path

Exit codes: 0 every check passed, 1 a check failed, 2 the environment is
missing something (Python < 3.11, git, the CLI).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
DDA = REPO / "scripts" / "dda.py"
SAMPLE = HERE / "sample_orders.csv"

SPEC = """# Analysis spec

## Question

Does the sample order feed carry a duplicate order_id, and how many rows are
affected?

## Decision it informs

Whether the weekly revenue number can ship or the feed must be fixed first.

## Tier

EXPLORE — a demo run; no outside decision rides on the answer.

## Rung

glance — one pass over one small file.

## Audience

## Destination

## Topics

## Population and time window

Orders placed 2026-01-01 through 2026-03-31 in the sample export.

## Data sources

- `orders` — the sample order export under test

## Metrics

Row count, distinct order_id count, duplicate order_id count, blank amount count.

## Hypotheses

## Planned comparisons and cuts

## Method

Read the export once, count rows, group by order_id, count blank amounts.

## Exclusion and outlier rules

None; every row is in scope.

## Reproduction tolerance

Exact counts; zero tolerance.

## Thresholds that would change the decision

Any duplicate order_id above zero blocks publishing revenue.

## Known risks

The export is a sample; one defect is planted on purpose.

## Prior exposure

none known

## Assumptions

Amount is USD; a blank amount means missing, not zero.

## Out of scope

Refunds and returns.

## Pattern tags
"""

CONFIG = """version: 1

default_tier: EXPLORE

data_roots:
  orders:
    paths: ["data"]
    pii: false
    min_tier: EXPLORE

publish_channels: {}

approvers: []
"""


class DemoError(RuntimeError):
    pass


def _say(label: str, text: str = "") -> None:
    print(f"{label:<11} {text}".rstrip())


def _dda(args: list[str], cwd: Path, env: dict[str, str], timeout: int = 60) -> str:
    """Run one dda command and return its stdout; fail loudly on anything else."""
    proc = subprocess.run(
        [sys.executable, str(DDA), *args],
        cwd=str(cwd), env=env, text=True, capture_output=True, timeout=timeout,
    )
    out = (proc.stdout or "").strip()
    if proc.returncode != 0:
        raise DemoError(
            f"dda {' '.join(args)} exited {proc.returncode}\n"
            f"--- stdout ---\n{out}\n--- stderr ---\n{(proc.stderr or '').strip()}"
        )
    return out


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _audit(path: Path) -> tuple[list[dict], list[str], int]:
    """Read the real rows and return (rows, duplicated ids, blank-amount count)."""
    with path.open(newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))
    ids = [(r.get("order_id") or "").strip() for r in rows]
    counts = Counter(ids)
    dupes = sorted(k for k, n in counts.items() if k and n > 1)
    blanks = sum(1 for r in rows if not (r.get("amount") or "").strip())
    return rows, dupes, blanks


def _footer_field(footer: str, name: str) -> str:
    for line in footer.splitlines():
        if line.lower().startswith(f"- **{name.lower()}:**"):
            return line.split(":**", 1)[1].strip()
    return ""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the SDDA 60-second demo.")
    ap.add_argument("--keep", action="store_true", help="keep the temp workdir and print its path")
    args = ap.parse_args(argv)

    if sys.version_info < (3, 11):
        print("needs Python 3.11 or newer (the dda CLI does too)", file=sys.stderr)
        return 2
    for path in (DDA, SAMPLE):
        if not path.is_file():
            print(f"missing {path}", file=sys.stderr)
            return 2
    if shutil.which("git") is None:
        print("git not found on PATH; the lock is a git commit", file=sys.stderr)
        return 2

    started = time.perf_counter()
    root = Path(tempfile.mkdtemp(prefix="sdda-demo-"))
    workdir = root / "workdir"
    env = dict(os.environ, DDA_HOME=str(root / "dda-home"), PYTHONIOENCODING="utf-8")
    ok = False
    try:
        subprocess.run(["git", "init", "-q", str(root)], check=True,
                       capture_output=True, env=env)
        _dda(["init", str(workdir)], root, env)
        (workdir / ".analysis" / "spec.md").write_text(SPEC, encoding="utf-8", newline="\n")
        (workdir / ".analysis" / "config.yaml").write_text(CONFIG, encoding="utf-8", newline="\n")
        data_dir = workdir / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        csv_path = data_dir / "orders.csv"
        shutil.copyfile(SAMPLE, csv_path)
        source_sha = _sha256(SAMPLE)

        print("SDDA demo: lock, audit, provenance")
        print()
        _say("workdir", str(workdir))

        # 1. Lock the spec before the data is opened.
        lock_out = _dda(["lock"], workdir, env)
        lock_line = lock_out.splitlines()[0]          # lock v1 <hash> — pre-data
        parts = lock_line.split()
        version, lock_hash, label = parts[1], parts[2], parts[-1]
        commit = lock_out.split("committed ", 1)[1].split()[0] if "committed " in lock_out else "?"
        _say("lock", f"{version} {lock_hash} — {label}")
        _say("", f"committed {commit} (the lock is a git commit, not a note)")

        # 2. Audit real rows through the CLI's metadata surface, then read them.
        meta = _dda(["meta", "orders", "--session", "sdda-demo"], workdir, env)
        table = next((ln.strip() for ln in meta.splitlines() if ln.strip().startswith("table ")), "")
        rows, dupes, blanks = _audit(csv_path)
        ids = {(r.get("order_id") or "").strip() for r in rows}
        _say("audit", f"{len(rows)} rows — {len(ids)} distinct order_id, "
                      f"{len(dupes)} duplicated ({', '.join(dupes) or 'none'}), "
                      f"{blanks} blank amount")
        if table:
            _say("", table)

        # 3. Profile: snapshot every locked source and fingerprint it.
        _dda(["profile"], workdir, env)
        profile = json.loads((workdir / ".analysis" / "profile.json").read_text(encoding="utf-8"))
        alias = profile["aliases"]["orders"]
        entry = next(iter(alias["files"].values()))
        _say("profile", f"orders.csv sha256 {entry['sha256'][:12]} — {entry['rows']} rows, "
                        f"{len(entry['columns'] or [])} columns")
        _say("", f"snapshot {alias['snapshot_dir']}/{entry['rel']} (copy, not the live file)")

        # 4. Provenance report: dda writes the footer, then checks it line by line.
        footer = _dda(["footer"], workdir, env) + "\n"
        report = workdir / "reports" / "provenance.md"
        report.write_text(footer, encoding="utf-8", newline="\n")
        check = _dda(["footer", "--check", str(report)], workdir, env)
        _say("provenance", f"{report.name} — {check}")
        _say("", _footer_field(footer, "Data"))

        # 5. The evidence chain must still verify end to end.
        chain = _dda(["verify-chain"], workdir, env)
        _say("chain", chain.splitlines()[-1])

        # Checks: the demo only passes if the story above is true.
        problems = []
        if label != "pre-data":
            problems.append(f"lock label is {label!r}, expected 'pre-data'")
        if len(rows) != entry.get("rows"):
            problems.append(f"audit counted {len(rows)} rows, profile recorded {entry.get('rows')}")
        if entry.get("sha256") != source_sha:
            problems.append("snapshot hash does not match examples/sample_orders.csv")
        if dupes != ["A-1013"]:
            problems.append(f"duplicate ids are {dupes!r}, expected ['A-1013']")
        if blanks:
            problems.append(f"{blanks} blank amount row(s); the sample plants only the duplicate")
        if "footer: ok" not in check:
            problems.append("provenance footer did not verify")
        if "chains: ok" not in chain:
            problems.append("evidence chain did not verify")

        print()
        if problems:
            for p in problems:
                print(f"FAIL {p}", file=sys.stderr)
            return 1
        print(f"demo ok in {time.perf_counter() - started:.1f}s — "
              f"lock {lock_hash}, defect {dupes[0]} found, footer verified")
        ok = True
        return 0
    except DemoError as exc:
        print(f"\nFAIL {exc}", file=sys.stderr)
        return 1
    except (OSError, subprocess.SubprocessError, KeyError, ValueError) as exc:
        print(f"\nFAIL {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        if ok and not args.keep:
            shutil.rmtree(root, ignore_errors=True)
        else:
            print(f"workdir kept: {root} (DDA_HOME={root / 'dda-home'})", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
