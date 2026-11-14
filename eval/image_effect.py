#!/usr/bin/env python3
"""Change 56's primary measure (plan 2026-11-09, updated 2026-11-12): do the image readings bring the expert's values
into the rules? Built and its cases fixed before the session.

Two steps, each its own command:
  1. `fix`, before the session (no model): the **image cases**, the session's cases with at least one usable technical
     reading of an image on their pages; and for each, its **image-only expert values**: the expert rule's detection
     values (at least 6 characters) that the page text lacks and a reading holds. Definitions as `eval/web_effect.py`
     (`grounded` on the page text the pipeline reads without images, `normalise_value`). Written to a file that is
     committed before the run.
  2. `compare`, after it: per version, the image cases whose **first rule** has at least one image-only expert value
     (`value_matches`), paired over the image cases, exact McNemar (`compare_runs.mcnemar`); any rule descriptive.
     If fewer than 5 image cases have any image-only expert value, the comparison cannot show the mechanism.
     Descriptive, from B's rows: readings placed, characters added, readings that reached the PoC stage; time per case.

A reading counts when it is read, marked technical and not blank: Change 56's `usable` (`backend/pipeline/images.py`
on its branch), written out here because `main` cannot import it before the merge.

Usage:
    .venv/bin/python eval/image_effect.py fix --readings eval/results/image_readings_gate86_final.jsonl \\
        --out eval/results/image_cases_gate86.json
    .venv/bin/python eval/image_effect.py compare --fixed eval/results/image_cases_gate86.json --a A.jsonl --b B.jsonl
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from eval.compare_runs import mcnemar  # noqa: E402
from eval.diagnose_detection import grounded  # noqa: E402
from eval.scorers import extract_detection_values, value_matches  # noqa: E402
from eval.web_effect import MIN_CHARS, rule_values  # noqa: E402

# The gate set (2026-11-12): tuning 42 + confirmation set 2 44, Windows/Linux scope.
SETS = {"tuning": ("eval/manifest.jsonl", 60, 0), "confirm2": ("eval/manifest_confirm2.jsonl", 0, 0)}
SCOPE = "windows-linux"
FEWEST_CASES = 5


def usable_text(reading: dict) -> str:
    """The reading's text as the page reader places it, or "" when it is not placed."""
    if not reading or reading.get("status") != "read" or reading.get("technical") is not True:
        return ""
    return str(reading.get("transcription") or "").replace("```", "'''").strip()


def image_cases(readings: list, manifest: dict, cases: set) -> dict:
    """{case: [usable reading texts]} for the cases (of `cases`) with at least one."""
    out = {}
    for r in readings:
        text = usable_text(r)
        if not text:
            continue
        for case in (manifest.get(r["url"]) or {}).get("cases") or []:
            if case in cases:
                out.setdefault(case, []).append(text)
    return out


def image_only_values(gold_rule: dict, report_text: str, reading_texts: list, min_chars: int = MIN_CHARS) -> list:
    """The expert rule's values the page text lacks and a reading holds, sorted."""
    out = set()
    for _, value in extract_detection_values((gold_rule or {}).get("detection")):
        if grounded(value, report_text, min_chars) is False and any(grounded(value, t, min_chars)
                                                                   for t in reading_texts):
            out.add(value)
    return sorted(out)


def found_in(values: list, row: dict, first_only: bool = True) -> list:
    """The values a rule of the row has (the first rule, or any)."""
    ours = rule_values(row, first_only=first_only)
    return [v for v in values if any(value_matches(v, p) for p in ours)]


def compare(fixed: dict, a: dict, b: dict) -> dict:
    """The primary over the image cases run in both versions."""
    cases = fixed["cases"]
    both = sorted(rid for rid in cases if rid in a and rid in b)
    values = {rid: cases[rid]["image_only_values"] for rid in both}
    first = [(bool(found_in(values[rid], a[rid])), bool(found_in(values[rid], b[rid]))) for rid in both]
    any_rule = [(bool(found_in(values[rid], a[rid], False)), bool(found_in(values[rid], b[rid], False)))
                for rid in both]
    with_values = sum(1 for rid in both if values[rid])
    return {"image_cases": len(both), "not_in_both": sorted(set(cases) - set(both)),
            "with_image_only_values": with_values, "can_show_the_mechanism": with_values >= FEWEST_CASES,
            "first_rule": mcnemar(first), "any_rule": mcnemar(any_rule),
            "values": {"image_only": sum(len(v) for v in values.values()),
                       "found_a": sum(len(found_in(values[rid], a[rid])) for rid in both),
                       "found_b": sum(len(found_in(values[rid], b[rid])) for rid in both)}}


def descriptive(case_ids: list, a: dict, b: dict) -> dict:
    """Per case, from B's own record of its images, and each version's time."""
    out = {}
    for rid in case_ids:
        record = ((b.get(rid) or {}).get("pipeline") or {}).get("image_reading") or {}
        out[rid] = {"placed": sum(p.get("placed") or 0 for p in record.get("pages") or []),
                    "chars_added": record.get("chars_added") or 0,
                    "reached_poc": len(record.get("reached_poc") or []),
                    "elapsed_a": (a.get(rid) or {}).get("elapsed_s"), "elapsed_b": (b.get(rid) or {}).get("elapsed_s")}
    return out


def _relative(path) -> str:
    """A path as recorded in a committed file: relative to the checkout (no local folder names)."""
    path = Path(path).resolve()
    return path.relative_to(REPO).as_posix() if path.is_relative_to(REPO) else path.name


def _jsonl(path) -> list:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def _gate_cases() -> list:
    import contextlib
    import io
    from argparse import Namespace

    from eval.run_eval import load_cases, select_cases
    out = []
    for name, (path, sample, seed) in SETS.items():
        with contextlib.redirect_stdout(io.StringIO()):
            cases = load_cases(REPO / path, REPO, 2000)
        for case in select_cases(cases, Namespace(sample=sample, seed=seed, scope=SCOPE, limit=0)):
            out.append({**case, "set": name})
    return out


def fix(readings_path: Path, manifest_path: Path) -> dict:
    import contextlib
    import io

    from eval.diagnose_detection import _case_text
    from eval.run_eval import load_github_manifest
    cases = {c["rule_id"]: c for c in _gate_cases()}
    manifest = {m["url"]: m for m in _jsonl(manifest_path)}
    readings = _jsonl(readings_path)
    found = image_cases(readings, manifest, set(cases))
    url_map = load_github_manifest(REPO / "eval/github_manifest.jsonl")
    out = {}
    for rid in sorted(found):
        case = cases[rid]
        gold = yaml.safe_load((REPO / case["rule_path"]).read_text(encoding="utf-8")) or {}
        with contextlib.redirect_stdout(io.StringIO()):
            text = _case_text(case, url_map)
        out[rid] = {"set": case["set"], "title": case.get("title", ""), "technical_readings": len(found[rid]),
                    "image_only_values": image_only_values(gold, text, found[rid])}
    return {"readings": {"path": _relative(readings_path),
                         "sha256": hashlib.sha256(Path(readings_path).read_bytes()).hexdigest()},
            "manifest": _relative(manifest_path), "session_cases": len(cases), "min_chars": MIN_CHARS,
            "image_cases": len(out), "with_image_only_values": sum(1 for v in out.values() if v["image_only_values"]),
            "cases": out}


def main(argv: list = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fix")
    f.add_argument("--readings", type=Path, required=True)
    f.add_argument("--manifest", type=Path, default=REPO / "eval" / "image_manifest.jsonl")
    f.add_argument("--out", type=Path, required=True)
    c = sub.add_parser("compare")
    c.add_argument("--fixed", type=Path, required=True)
    c.add_argument("--a", type=Path, required=True)
    c.add_argument("--b", type=Path, required=True)
    c.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    if args.cmd == "fix":
        result = fix(args.readings, args.manifest)
        args.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
        by_set = {}
        for v in result["cases"].values():
            by_set.setdefault(v["set"], [0, 0])
            by_set[v["set"]][0] += 1
            by_set[v["set"]][1] += bool(v["image_only_values"])
        print(f"{result['session_cases']} session cases; image cases {result['image_cases']} "
              f"({', '.join(f'{k} {n}' for k, (n, _) in sorted(by_set.items()))}); with an image-only expert value "
              f"{result['with_image_only_values']} ({', '.join(f'{k} {w}' for k, (_, w) in sorted(by_set.items()))}); "
              f"values {sum(len(v['image_only_values']) for v in result['cases'].values())}")
        print(f"the comparison can show the mechanism: {result['with_image_only_values'] >= FEWEST_CASES} "
              f"(needs at least {FEWEST_CASES}); written: {args.out}")
        return 0
    fixed = json.loads(args.fixed.read_text(encoding="utf-8"))
    a = {r["rule_id"]: r for r in _jsonl(args.a)}
    b = {r["rule_id"]: r for r in _jsonl(args.b)}
    out = compare(fixed, a, b)
    desc = descriptive(sorted(fixed["cases"]), a, b)
    out["descriptive"] = desc
    print(json.dumps({k: v for k, v in out.items() if k != "descriptive"}, indent=1))
    shown = [d for d in desc.values() if d["elapsed_a"] is not None and d["elapsed_b"] is not None]
    if shown:
        print(f"image cases, B: placed {sum(d['placed'] for d in shown)}, characters added median "
              f"{statistics.median(d['chars_added'] for d in shown)}, reached the PoC stage "
              f"{sum(d['reached_poc'] for d in shown)}; time per case median A {statistics.median(d['elapsed_a'] for d in shown):.0f} s, "
              f"B {statistics.median(d['elapsed_b'] for d in shown):.0f} s")
    if args.out:
        args.out.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
