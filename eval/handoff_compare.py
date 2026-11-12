#!/usr/bin/env python3
"""Change 62's mechanism measures, two versions' rows against each other (fixed in its plan, log 2026-11-11 night,
before this tool and before the rows were read).

The unit is the hand-off measure's unit 1 (`eval/handoff_funnel.py`): an expert value the report holds. The reports
are the same in both versions, so the values are too; a value is paired with itself, case by case.

  Primary     of those values, the ones in a final rule: A against B, paired by value, exact McNemar (B must rise
              at p < 0.05). Values cluster by case, which the test does not allow for, so it is also read without
              named cases (`--without`, the two file-list cases in the plan) and per case: cases with more against
              fewer values in a final rule in B, exact sign test (ties left out).
  Secondary   per version, descriptive: values given and not written; of the values given as an indicator, those
              in a final rule.
  Record      B's evidence list (Change 62's rows only): items given, held by a final rule, given a reason in the
              Notes only, neither; items left out as recorded by no log source.

Whether a value is in the report and in a final rule depends only on the report and the final rules; how it was
given is rebuilt from the row (the hand-off measure reads Change 62's rows through their record).

Usage:
    .venv/bin/python eval/handoff_compare.py --a A.jsonl --b B.jsonl --scope windows-linux \\
        [--without ID_PREFIX ...] [--out summary.json]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from eval.compare_runs import mcnemar  # noqa: E402
from eval.scope import SCOPES  # noqa: E402

LOST_AT_WRITER = "given, not written"
IN_FINAL = "in a final rule"


def _held(case: dict) -> dict:
    """{value: in a final rule} for the expert values the report holds."""
    return {v["value"]: bool(v["in_final_rule"]) for v in case["values"] if v["in_report"] is True}


def resolve_ids(prefixes, ids) -> set:
    """Each prefix must name exactly one case."""
    out = set()
    for prefix in prefixes or []:
        found = [i for i in ids if str(i).startswith(prefix)]
        if len(found) != 1:
            raise ValueError(f"{prefix!r} names {len(found)} cases, not one")
        out.add(found[0])
    return out


def paired_values(cases_a: list, cases_b: list, without=frozenset()) -> dict:
    a = {c["rule_id"]: c for c in cases_a}
    b = {c["rule_id"]: c for c in cases_b}
    both = [rid for rid in a if rid in b and rid not in without]
    pairs, unpaired, more, fewer, same = [], 0, 0, 0, 0
    for rid in both:
        held_a, held_b = _held(a[rid]), _held(b[rid])
        unpaired += len(held_a.keys() ^ held_b.keys())
        common = sorted(held_a.keys() & held_b.keys())
        pairs += [(held_a[v], held_b[v]) for v in common]
        if not common:
            continue
        n_a, n_b = sum(held_a[v] for v in common), sum(held_b[v] for v in common)
        more += n_b > n_a
        fewer += n_b < n_a
        same += n_b == n_a
    sign = mcnemar([(True, False)] * fewer + [(False, True)] * more)
    return {"cases": len(both), "left_out": sorted(without & (a.keys() | b.keys())),
            "cases_in_one_version_only": len(a.keys() ^ b.keys()), "unpaired_values": unpaired,
            "values": mcnemar(pairs),
            "per_case": {"cases_with_values": more + fewer + same, "more_in_b": more, "fewer_in_b": fewer,
                         "same": same, "p": sign["p"]}}


def secondary(cases: list) -> dict:
    held = [v for c in cases for v in c["values"] if v["in_report"] is True]
    by_indicator = [v for v in held if v["given"] == "indicator"]
    return {"given_not_written": sum(v["step"] == LOST_AT_WRITER for v in held),
            "given_by_indicator": len(by_indicator),
            "given_by_indicator_in_final_rule": sum(v["step"] == IN_FINAL for v in by_indicator)}


def evidence_record(rows: list) -> dict:
    """Over Change 62's rows: the items given; held by a final rule; with a reason in the Notes and not held;
    neither. Reasons naming an item not given are not counted."""
    records = [(r.get("pipeline") or {}).get("evidence_list") for r in rows]
    records = [rec for rec in records if isinstance(rec, dict)]
    out = {"rows_with_record": len(records), "items_given": 0, "from": Counter(), "in_a_final_rule": 0,
           "reason_only": 0, "neither": 0, "cases_with_an_item_neither": 0, "left_out_as_unlogged": 0}
    for rec in records:
        given = rec.get("given") or []
        held = {int(n) for n in rec.get("in_final_rule") or []}
        reasons = {int(n) for n in (rec.get("reasons") or {})}
        numbers = [int(i["n"]) for i in given]
        out["items_given"] += len(given)
        out["from"].update(str(i.get("from")) for i in given)
        out["in_a_final_rule"] += sum(n in held for n in numbers)
        out["reason_only"] += sum(n not in held and n in reasons for n in numbers)
        neither = sum(n not in held and n not in reasons for n in numbers)
        out["neither"] += neither
        out["cases_with_an_item_neither"] += neither > 0
        out["left_out_as_unlogged"] += int(rec.get("left_out") or 0)
    out["from"] = dict(out["from"])
    return out


def _line(label: str, r: dict) -> str:
    v, p = r["values"], r["per_case"]
    return (f"{label}: {r['cases']} cases; values the report holds, paired {v['n']} (unpaired {r['unpaired_values']}); "
            f"in a final rule A {v['a_true']}, B {v['b_true']} (only A {v['only_a']}, only B {v['only_b']}; "
            f"exact McNemar p = {v['p']:.4f})\n"
            f"    per case ({p['cases_with_values']} with values): more in B {p['more_in_b']}, fewer {p['fewer_in_b']}, "
            f"same {p['same']}; exact sign test p = {p['p']:.4f}")


def main(argv: list = None) -> int:
    from eval.handoff_funnel import funnel_cases, load_rows
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--a", type=Path, required=True)
    parser.add_argument("--b", type=Path, required=True)
    parser.add_argument("--scope", choices=sorted(SCOPES), default=None)
    parser.add_argument("--without", nargs="*", default=[], help="case-id prefixes to also read without")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    rows_a, rows_b = load_rows(args.a, args.scope), load_rows(args.b, args.scope)
    cases_a, cases_b = funnel_cases(rows_a), funnel_cases(rows_b)
    without = resolve_ids(args.without, [c["rule_id"] for c in cases_a])
    out = {"a": str(args.a.name), "b": str(args.b.name), "all": paired_values(cases_a, cases_b)}
    if without:
        out["without"] = paired_values(cases_a, cases_b, without)
    out["secondary"] = {"a": secondary(cases_a), "b": secondary(cases_b)}
    out["record_b"] = evidence_record(rows_b)
    print(f"A: {args.a.name}   B: {args.b.name}   in a cases {len(cases_a)}, in b {len(cases_b)}; "
          f"in one version only {out['all']['cases_in_one_version_only']}")
    print(_line("Primary, all cases", out["all"]))
    if without:
        print(_line(f"Primary, without {', '.join(i[:8] for i in sorted(without))}", out["without"]))
    for arm in ("a", "b"):
        s = out["secondary"][arm]
        print(f"Secondary {arm.upper()}: given, not written {s['given_not_written']}; given as an indicator "
              f"{s['given_by_indicator']}, of those in a final rule {s['given_by_indicator_in_final_rule']}")
    print(f"B's evidence list: {out['record_b']}")
    if args.out:
        args.out.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
        print(f"written: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
