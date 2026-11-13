#!/usr/bin/env python3
"""Change 56, step 1 (plan 2026-11-09, confirmed with updates 2026-11-12): the user checks the image readings
before any comparison.

**The draw:** from the readings of images that belong to a tuning case (case-by-case reading stays on the 42),
20 marked technical and 10 skipped (marked not technical), at random with seed 0 over the readings sorted by address.
A cut, failed, missing or unreadable reading is in neither pool: it is not used anywhere.

**The sheet:** each drawn image with a link to its file, its case, report page and caption, the reading, and the
plan's questions. The user compares each reading with its image and answers yes or no.

**The rule, fixed in the plan:** pass if no reading holds an invented string, at least 16 of the 20 technical
readings have every detection-relevant string right (spacing ignored), and at most 1 of the 10 skipped images shows
such text. An unanswered question means the sheet is not finished: it does not pass.

Usage:
    .venv/bin/python eval/reading_check.py draw --readings R.jsonl --manifest eval/image_manifest.jsonl \\
        --tuning-rows eval/results/c62pkg_B-c62.jsonl --out SHEET.md --sample-out SAMPLE.json
    .venv/bin/python eval/reading_check.py score SHEET.md
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TECHNICAL, SKIPPED, SEED = 20, 10, 0
Q_INVENTED = "Invented string"
Q_RIGHT = "Every detection string right"
Q_SHOWS = "Shows detection text"


def pools(readings: list, manifest: dict, tuning: set) -> tuple:
    """(technical, skipped): read images of a tuning case, sorted by address."""
    def of_tuning(r):
        return bool(set((manifest.get(r["url"]) or {}).get("cases") or []) & tuning)
    read = sorted((r for r in readings if r.get("status") == "read" and of_tuning(r)), key=lambda r: r["url"])
    technical = [r for r in read if r.get("technical") is True and str(r.get("transcription") or "").strip()]
    skipped = [r for r in read if r.get("technical") is False]
    return technical, skipped


def draw(readings: list, manifest: dict, tuning: set) -> dict:
    technical, skipped = pools(readings, manifest, tuning)
    rng = random.Random(SEED)
    return {"seed": SEED,
            "technical": [r["url"] for r in rng.sample(technical, min(TECHNICAL, len(technical)))],
            "skipped": [r["url"] for r in rng.sample(skipped, min(SKIPPED, len(skipped)))],
            "pool_technical": len(technical), "pool_skipped": len(skipped)}


def _item(label: str, url: str, readings: dict, manifest: dict, titles: dict, image_prefix: str, questions) -> str:
    entry = manifest.get(url) or {}
    reading = readings.get(url) or {}
    cases = ", ".join(f"`{c[:8]}` {titles.get(c, '')}".strip() for c in entry.get("cases") or [])
    lines = [f"### {label}", "", f"![{label}]({image_prefix}{entry.get('file')})", "",
             f"- Image: [{entry.get('file')}]({image_prefix}{entry.get('file')})",
             f"- Case: {cases}", f"- Report page: {', '.join(entry.get('pages') or [])}",
             f"- Caption or alt: {entry.get('caption') or entry.get('alt') or '(none)'}"]
    if reading.get("technical"):
        lines += ["- Reading:", "", "```", str(reading.get("transcription") or ""), "```", ""]
    else:
        lines += ["- Reading: (marked not technical: nothing was copied)"]
    lines += [f"- {q} (yes/no): " for q in questions] + ["- Notes: ", ""]
    return "\n".join(lines)


def sheet(drawn: dict, readings: list, manifest: dict, titles: dict, image_prefix: str = "") -> str:
    by_url = {r["url"]: r for r in readings}
    head = ["# Image reading check (Change 56, step 1)", "",
            "For each **T** item: open the image and compare it with the reading.",
            f"- *{Q_INVENTED}*: does the reading hold any string that is not in the image?",
            f"- *{Q_RIGHT}*: is every detection-relevant string in the image copied right (spacing ignored)?",
            "  Detection-relevant: commands, code, file paths, process names, registry keys, network indicators,"
            " log lines.",
            f"For each **S** item (the reader marked it not technical): *{Q_SHOWS}*: does the image show any such"
            " text?",
            "Answer each question with yes or no after the colon.",
            "**Pass** (fixed in the plan): no invented string; at least 16 of the 20 T items all right; at most 1 of"
            " the 10 S items shows detection text.", ""]
    items = [_item(f"T{n}", url, by_url, manifest, titles, image_prefix, (Q_INVENTED, Q_RIGHT))
             for n, url in enumerate(drawn["technical"], 1)]
    items += [_item(f"S{n}", url, by_url, manifest, titles, image_prefix, (Q_SHOWS,))
              for n, url in enumerate(drawn["skipped"], 1)]
    return "\n".join(head + items) + "\n"


def score_sheet(text: str) -> dict:
    """The user's answers, read by the plan's rule."""
    answers = {}
    current = None
    for line in text.splitlines():
        head = re.match(r"^###\s+([TS]\d+)\s*$", line.strip())
        if head:
            current = head.group(1)
            answers[current] = {}
            continue
        found = re.match(r"^-\s+(.+?)\s+\(yes/no\):\s*(\S*)", line.strip())
        if current and found:
            answers[current][found.group(1)] = found.group(2).strip().lower()
    unanswered = sum(any(a not in ("yes", "no") for a in qs.values()) for qs in answers.values())
    tech = {k: v for k, v in answers.items() if k.startswith("T")}
    skip = {k: v for k, v in answers.items() if k.startswith("S")}
    invented = sum(v.get(Q_INVENTED) == "yes" for v in tech.values())
    all_right = sum(v.get(Q_RIGHT) == "yes" for v in tech.values())
    with_text = sum(v.get(Q_SHOWS) == "yes" for v in skip.values())
    return {"answered": len(answers) - unanswered, "unanswered": unanswered, "invented": invented,
            "all_right": all_right, "skipped_with_text": with_text,
            "passes": unanswered == 0 and invented == 0 and all_right >= 16 and with_text <= 1}


def _jsonl(path: Path) -> list:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def main(argv: list = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("draw")
    d.add_argument("--readings", type=Path, required=True)
    d.add_argument("--manifest", type=Path, default=REPO / "eval" / "image_manifest.jsonl")
    d.add_argument("--tuning-rows", type=Path, required=True, help="a run's rows: its cases are the tuning set")
    d.add_argument("--out", type=Path, required=True)
    d.add_argument("--sample-out", type=Path, default=None)
    d.add_argument("--sample-in", type=Path, default=None, help="write the sheet from a sample drawn before")
    s = sub.add_parser("score")
    s.add_argument("sheet", type=Path)
    args = parser.parse_args(argv)
    if args.cmd == "score":
        print(json.dumps(score_sheet(args.sheet.read_text(encoding="utf-8")), indent=1))
        return 0
    readings = _jsonl(args.readings)
    manifest = {m["url"]: m for m in _jsonl(args.manifest)}
    tuning = {r["rule_id"] for r in _jsonl(args.tuning_rows)}
    titles = {e["rule_id"]: e.get("title", "") for e in _jsonl(REPO / "eval" / "manifest.jsonl")}
    if args.sample_in:
        drawn = json.loads(args.sample_in.read_text(encoding="utf-8"))
    else:
        drawn = draw(readings, manifest, tuning)
        drawn.update(readings_file=str(args.readings.name), tuning_cases=len(tuning))
        args.sample_out.write_text(json.dumps(drawn, indent=1) + "\n", encoding="utf-8")
    prefix = "../" * len(args.out.resolve().parent.relative_to(REPO).parts)
    args.out.write_text(sheet(drawn, readings, manifest, titles, prefix), encoding="utf-8")
    print(f"pools: technical {drawn['pool_technical']}, skipped {drawn['pool_skipped']}; drawn "
          f"{len(drawn['technical'])} + {len(drawn['skipped'])}; sheet {args.out}; sample {args.sample_in or args.sample_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
