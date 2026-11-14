#!/usr/bin/env python3
"""Change 64's measure (plan in the log, 2026-11-14, amended the same day before the build): what the rule writer
does with the paths it is given. Definitions fixed before this tool and before any reading with it.

  A path item: an evidence item given to the rule writer (`pipeline.evidence_list.given` in the row) whose string,
  read as `indicator_use` reads it (lower case, a doubled backslash as one),
      - has no `://` and no `[.]`;
      - begins with a drive letter and `:\\`, with `\\`, with `/`, with `%`, or with a registry hive name and `\\`;
      - has at least two parts when split at `\\` and `/`.
  Its state against the final rules (`rules_yaml`; exclusions skipped, as in `indicator_use`):
      kept                  `indicator_use`'s matching: a rule value contains it, or is inside it and at least half
                            as long
      cut to the file name  not kept, and a rule value with its leading `\\` or `/` removed equals the item's last part
      in no rule            neither
  Per case: of the path items a final rule uses (kept or cut), the share kept.

Limits, the same for every version (disclosed in the log): a command line that begins with a path counts as a path
item; a file name at least half as long as its path counts as kept, so cuts are undercounted.

Watched with it (expected 0): final rules that hold placeholder text of the rule writer's example, which Change 64
turns into a skeleton (`SKELETON_PLACEHOLDERS`, fixed with the prompt's wording; a copy of one is a copied example).

One run: the counts. Two runs (A then B): the share kept paired over the cases where both use at least one path
item, mean difference B - A with a bootstrap 95% CI (`compare_runs.continuous`: 10,000 resamples, seed 0), met when
the interval is entirely above 0; cases with at least one cut path and cases with at least one kept path, paired
exact McNemar (`compare_runs.mcnemar`); the guard fails when fewer cases keep a path in B at p < 0.05.

Usage:
    .venv/bin/python eval/path_use.py eval/results/RUN.jsonl [--scope windows-linux] [--list] [--out summary.json]
    .venv/bin/python eval/path_use.py eval/results/A.jsonl eval/results/B.jsonl [--scope windows-linux]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Optional

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from backend.pipeline.indicator_use import _detection_values, _matches, _norm  # noqa: E402
from eval.compare_runs import continuous, mcnemar  # noqa: E402
from eval.scope import SCOPES, in_scope  # noqa: E402

KEPT, CUT, NO_RULE = "kept", "cut to the file name", "in no rule"
KEYS = {KEPT: "kept", CUT: "cut", NO_RULE: "in_no_rule"}
# The registry's root keys and their short names (Windows' own names, not a list of findings).
HIVES = ("hkey_local_machine", "hkey_current_user", "hkey_users", "hkey_classes_root", "hkey_current_config",
         "hklm", "hkcu", "hku", "hkcr", "hkcc")
_BEGINS = re.compile(r"^(?:[a-z]:\\|\\|/|%|(?:" + "|".join(HIVES) + r")\\)")
P_HARM = 0.05
# The placeholders of the rule writer's example as Change 64 writes it (lower case). The branch's tests hold the
# example to exactly these, so a copied placeholder is counted.
SKELETON_PLACEHOLDERS = (
    "<one sentence: which step of the attack this rule detects, and what in the report shows it>",
    "<what the rule detects>", "<new uuid>", "<what the rule detects and why it shows the attack>",
    "<a url from the reference urls above>", "<the mitre att&ck url of the rule's technique>",
    "<tactic, its words joined with hyphens>", "<number of the technique>",
    "<a category from the taxonomy>", "<the product whose log it is>",
    "<a field of that log source>", "<folder>", "<file name>", "<another field of that log source>",
    "<a string from the evidence list>", "<another string of the same kind>",
    "<a legitimate activity that looks the same>", "<informational, low, medium, high or critical>",
    "<number>", "<why this item is in no rule>")


def path_parts(value) -> Optional[list]:
    """The parts of a path item, or None when the string is not one."""
    text = _norm(value) if value is not None else ""
    if not text or "://" in text or "[.]" in text or not _BEGINS.match(text):
        return None
    parts = [p for p in re.split(r"[\\/]+", text) if p]
    return parts if len(parts) >= 2 else None


def path_state(value, rule_values: list) -> Optional[str]:
    """A path item's state against the rules' detection values (as `_detection_values` gives them); None when the
    string is not a path item."""
    parts = path_parts(value)
    if parts is None:
        return None
    text = _norm(value)
    if any(_matches(text, v) for v in rule_values):
        return KEPT
    if any(v.lstrip("\\/") == parts[-1] for v in rule_values):
        return CUT
    return NO_RULE


def placeholder_rules(row: dict) -> int:
    """The row's final rules that hold a placeholder of the rule writer's example."""
    return sum(any(p in str(text).lower() for p in SKELETON_PLACEHOLDERS) for text in row.get("rules_yaml") or [])


def case_paths(row: dict) -> Optional[dict]:
    """The case's path items and their states; None when the row holds no evidence record."""
    record = (row.get("pipeline") or {}).get("evidence_list")
    if not isinstance(record, dict):
        return None
    given = [i for i in record.get("given") or [] if isinstance(i, dict)]
    values = [v for text in row.get("rules_yaml") or [] for v in _detection_values(text)]
    items = []
    for item in given:
        state = path_state(item.get("value"), values)
        if state is not None:
            items.append({"n": item.get("n"), "value": item.get("value"), "state": state})
    out = {"rule_id": row.get("rule_id"), "title": row.get("title"), "evidence_items": len(given),
           "path_items": len(items), "items": items, "placeholder_rules": placeholder_rules(row)}
    for state, key in KEYS.items():
        out[key] = sum(i["state"] == state for i in items)
    used = out["kept"] + out["cut"]
    out["share_kept"] = out["kept"] / used if used else None
    return out


def summarise(cases: list) -> dict:
    shares = [c["share_kept"] for c in cases if c["share_kept"] is not None]
    kept, cut = sum(c["kept"] for c in cases), sum(c["cut"] for c in cases)
    return {"cases": len(cases), "evidence_items": sum(c["evidence_items"] for c in cases),
            "path_items": sum(c["path_items"] for c in cases),
            "kept": kept, "cut": cut, "in_no_rule": sum(c["in_no_rule"] for c in cases),
            "cases_with_a_path_item": sum(c["path_items"] > 0 for c in cases),
            "cases_using_a_path": len(shares),
            "cases_with_a_cut_path": sum(c["cut"] > 0 for c in cases),
            "cases_with_a_kept_path": sum(c["kept"] > 0 for c in cases),
            "rules_with_placeholder_text": sum(c["placeholder_rules"] for c in cases),
            "cases_with_placeholder_text": sum(c["placeholder_rules"] > 0 for c in cases),
            "mean_share_kept": sum(shares) / len(shares) if shares else None,
            "pooled_share_kept": kept / (kept + cut) if kept + cut else None}


def compare(a: dict, b: dict) -> dict:
    """Two runs' cases ({rule_id: `case_paths`}), paired."""
    both = sorted(set(a) & set(b))
    pairs = [(a[rid]["share_kept"], b[rid]["share_kept"]) for rid in both
             if a[rid]["share_kept"] is not None and b[rid]["share_kept"] is not None]
    share = continuous(pairs)
    kept_path = mcnemar([(a[rid]["kept"] > 0, b[rid]["kept"] > 0) for rid in both])
    return {"cases_in_both": len(both), "not_in_both": sorted(set(a) ^ set(b)),
            "share_kept": share,
            "primary_met": share["ci"][0] is not None and share["ci"][0] > 0,
            "cut_path": mcnemar([(a[rid]["cut"] > 0, b[rid]["cut"] > 0) for rid in both]),
            "kept_path": kept_path,
            "guard_fails": kept_path["b_true"] < kept_path["a_true"] and kept_path["p"] < P_HARM,
            "pooled": {name: {key: sum(run[rid][key] for rid in both) for key in KEYS.values()}
                       for name, run in (("a", a), ("b", b))}}


def load_cases(path: Path, scope: Optional[str] = None) -> tuple:
    """({rule_id: case}, rows without an evidence record) for the rows that finished (`rules_yaml` present)."""
    rows = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    rows = [r for r in rows if r.get("rules_yaml") is not None and (not scope or in_scope(r, scope))]
    cases = {r["rule_id"]: case_paths(r) for r in rows}
    return {rid: c for rid, c in cases.items() if c is not None}, sum(c is None for c in cases.values())


def _fmt(x) -> str:
    return "n/a" if x is None else f"{x:.3f}"


def print_summary(label: str, s: dict, no_record: int) -> None:
    print(f"{label}: {s['cases']} cases ({no_record} more without an evidence record); evidence items "
          f"{s['evidence_items']}; path items {s['path_items']}: kept {s['kept']}, cut to the file name {s['cut']}, "
          f"in no rule {s['in_no_rule']}")
    print(f"  cases with a path item {s['cases_with_a_path_item']}; using at least one {s['cases_using_a_path']}; "
          f"with at least one cut {s['cases_with_a_cut_path']}; with at least one kept {s['cases_with_a_kept_path']}")
    print(f"  share of the used path items kept: per case, mean {_fmt(s['mean_share_kept'])} over "
          f"{s['cases_using_a_path']} cases; pooled {_fmt(s['pooled_share_kept'])} "
          f"({s['kept']} of {s['kept'] + s['cut']})")
    print(f"  final rules holding the example's placeholder text: {s['rules_with_placeholder_text']} "
          f"(in {s['cases_with_placeholder_text']} cases)")


def print_comparison(c: dict) -> None:
    p, cut, kept = c["share_kept"], c["cut_path"], c["kept_path"]
    print(f"Paired, {c['cases_in_both']} cases in both ({len(c['not_in_both'])} in one only)")
    print(f"  share kept, {p['n']} cases where both use a path item: A {_fmt(p['mean_a'])}, B {_fmt(p['mean_b'])}, "
          f"B - A {_fmt(p['diff'])}, 95% CI [{_fmt(p['ci'][0])}, {_fmt(p['ci'][1])}]; better {p['better']}, "
          f"worse {p['worse']}, same {p['same']}; interval entirely above 0: {c['primary_met']}")
    print(f"  pooled: A {c['pooled']['a']}; B {c['pooled']['b']}")
    print(f"  cases with at least one cut path: A {cut['a_true']}, B {cut['b_true']} of {cut['n']} "
          f"(only A {cut['only_a']}, only B {cut['only_b']}, McNemar p = {cut['p']:.3f})")
    print(f"  cases with at least one kept path: A {kept['a_true']}, B {kept['b_true']} of {kept['n']} "
          f"(only A {kept['only_a']}, only B {kept['only_b']}, McNemar p = {kept['p']:.3f}); "
          f"guard fails: {c['guard_fails']}")


def main(argv: list = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("results", type=Path, nargs="+", help="one run, or two (A then B) to compare them")
    parser.add_argument("--scope", choices=sorted(SCOPES), default=None)
    parser.add_argument("--list", action="store_true", help="each case's path items and their states")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    if len(args.results) > 2:
        parser.error("one run, or two")
    runs = [load_cases(path, args.scope) for path in args.results]
    out = {"runs": []}
    for path, (cases, no_record) in zip(args.results, runs):
        s = summarise(list(cases.values()))
        print_summary(path.name, s, no_record)
        out["runs"].append({"file": path.name, "summary": s, "without_an_evidence_record": no_record,
                            "cases": list(cases.values())})
        if args.list:
            for c in cases.values():
                if c["items"]:
                    print(f"\n{str(c['rule_id'])[:8]} {str(c['title'])[:60]}  kept {c['kept']}, cut {c['cut']}, "
                          f"in no rule {c['in_no_rule']}")
                    for i in c["items"]:
                        print(f"    {i['state']:20s} E{i['n']} {str(i['value'])[:80]}")
    if len(runs) == 2:
        out["comparison"] = compare(runs[0][0], runs[1][0])
        print_comparison(out["comparison"])
    if args.out:
        args.out.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
        print(f"\nwritten: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
