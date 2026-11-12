#!/usr/bin/env python3
"""Where the attack is lost between the analysis and the rules (definitions in the log, 2026-11-11 evening, fixed
before this tool and before the reading; post-hoc, descriptive).

Per case, against the expert rule (`rule_path`):

  Unit 1, the expert's values (S5v's (field, value) pairs, exclusions skipped; judged at 3+ characters after a
  leading path separator). Each value the report holds gets the furthest step it reaches:
      not given           in the report, not in what the rule writer is given
      given, not written  given, in no rule the writer wrote (`pre_review_rules`, or `first_pass_rules` when the
                          case was regenerated)
      removed by review   in the last answer before review, not in a final rule
      first answer only   in the first answer's final rules only (lost at the regeneration)
      in a final rule     any final rule; the first rule is read apart
  How a value was given, the most direct way first: a candidate pattern as shown, a footprint step, an indicator,
  only in a description, only in the "do not use" list. Values the report does not hold are out of reach.
  Unit 2, the expert's log source: named in what the writer is given; the log source of some final rule; the
  first rule's.
  Unit 3, the parent process (expert rules with a `Parent...` field): a footprint step that starts a program in
  `process_creation`; a rule the writer wrote with such a field; a final rule with one; the expert's parent value
  in a final rule's `Parent...` field.

What the writer is given is rebuilt from the row with the pipeline's own formatting (`stage_generate`): the vector
summary, the candidate patterns as shown (Change 59), the footprint, the indicators, the attack summary, the
techniques, the analysis's log-source suggestions; the "do not use" list apart. The retrieved SigmaHQ rules are not
saved: a value reaching the writer only through them counts as not given (a value in a rule that was never given is
counted). The pipeline's formatting is today's, so read rows of today's version only.

Usage:
    .venv/bin/python eval/handoff_funnel.py eval/results/RUN.jsonl --scope windows-linux [--list] [--out summary.json]
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Optional

import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from backend.pipeline.stage_attack_vector import SIGMA_CATEGORY_FOR_TELEMETRY, AttackVectorStage  # noqa: E402
from eval.diagnose_detection import _strings, grounded  # noqa: E402
from eval.scope import SCOPES, in_scope  # noqa: E402
from eval.scorers import extract_detection_values, strip_code_fences, value_matches  # noqa: E402

MIN_CHARS = 3
STEPS = ("not given", "given, not written", "removed by review", "first answer only", "in a final rule")
GIVEN_BY = ("pattern", "footprint", "indicator", "description", "do not use only")


# --- what the rule writer is given -----------------------------------------------------------------------------------

def writer_inputs(row: dict) -> dict:
    pipeline = row.get("pipeline") or {}
    vector = pipeline.get("attack_vector") or {}
    shown = [s for s in vector.get("payload_signatures") or [] if isinstance(s, dict)
             and s.get("log_source") != "none"][:10]
    indicators = [i for i in pipeline.get("indicators") or [] if isinstance(i, dict)]
    record = pipeline.get("evidence_list")
    if isinstance(record, dict):
        # Change 62's rows: the patterns and indicators reach the writer only as the evidence list's items, as
        # recorded (an indicator marked as recorded by no log source is not among them).
        given = record.get("given") or []
        patterns = {str(i.get("value")) for i in given if i.get("from") == "pattern"}
        values = {str(i.get("value")) for i in given if i.get("from") == "indicator"}
        shown = [s for s in shown if str(s.get("pattern") or "") in patterns]
        indicators = [i for i in indicators if str(i.get("value") or "") in values]
    return {
        "pattern": "\n".join(str(s.get("pattern") or "") for s in shown),
        "footprint": AttackVectorStage.format_host_footprint(vector),
        "indicator": "\n".join(str(i.get("value") or "") for i in indicators),
        "description": "\n".join([
            AttackVectorStage.format_vector_summary(vector),
            _strings([{k: v for k, v in s.items() if k != "pattern"} for s in shown]),
            _strings([{k: v for k, v in i.items() if k != "value"} for i in indicators]),
            _strings(pipeline.get("attack_summary")), _strings(pipeline.get("ttp_mappings")),
            _strings(pipeline.get("logsource_suggestions"))]),
        "do_not_use": AttackVectorStage.format_incidental_blacklist(vector),
    }


# --- rules ------------------------------------------------------------------------------------------------------------

def _rule(text) -> Optional[dict]:
    try:
        rule = yaml.safe_load(strip_code_fences(text) if isinstance(text, str) else "")
    except yaml.YAMLError:
        return None
    return rule if isinstance(rule, dict) else None


def _values(texts) -> list:
    """The (field, value) pairs of each rule, in order."""
    out = []
    for text in texts or []:
        rule = _rule(text)
        out.append(extract_detection_values(rule.get("detection")) if rule else set())
    return out


def _holds(value: str, rules: list) -> bool:
    return any(value_matches(value, v) for pairs in rules for _, v in pairs)


def _rule_sets(row: dict) -> dict:
    pipeline = row.get("pipeline") or {}
    final = _values(row.get("rules_yaml"))
    return {"final": final, "first": final[:1], "pre": _values(pipeline.get("pre_review_rules")),
            "first_pass": _values(pipeline.get("first_pass_rules"))}


# --- one value --------------------------------------------------------------------------------------------------------

def value_step(value: str, report_text: str, given: dict, row: dict, rules: Optional[dict] = None) -> dict:
    rules = rules if rules is not None else _rule_sets(row)
    in_report = grounded(value, report_text, MIN_CHARS)
    out = {"value": value, "in_report": in_report, "given": None, "step": None,
           "in_final_rule": _holds(value, rules["final"]), "first_rule": _holds(value, rules["first"])}
    if in_report is None:
        return out
    for how, key in (("pattern", "pattern"), ("footprint", "footprint"), ("indicator", "indicator"),
                     ("description", "description"), ("do not use only", "do_not_use")):
        if grounded(value, given[key], MIN_CHARS):
            out["given"] = how
            break
    if not in_report:
        out["step"] = "out of reach"
    elif out["in_final_rule"]:
        out["step"] = "in a final rule"
    elif _holds(value, rules["pre"]):
        out["step"] = "removed by review"
    elif _holds(value, rules["first_pass"]):
        out["step"] = "first answer only"
    elif out["given"]:
        out["step"] = "given, not written"
    else:
        out["step"] = "not given"
    return out


# --- the case ---------------------------------------------------------------------------------------------------------

def logsource_key(source) -> Optional[tuple]:
    """A log source as ("category", name) or ("service", product, service): from a rule's or a suggestion's
    `logsource` dict, or from a telemetry label (`process_creation`, `windows/security`, an old label)."""
    if isinstance(source, dict):
        category = str(source.get("category") or "").strip().lower()
        if category:
            return ("category", category)
        product = str(source.get("product") or "").strip().lower() or None
        service = str(source.get("service") or "").strip().lower() or None
        return ("service", product, service) if (product or service) else None
    label = str(source or "").strip().lower()
    if not label or label == "none":
        return None
    if label in SIGMA_CATEGORY_FOR_TELEMETRY:
        return ("category", SIGMA_CATEGORY_FOR_TELEMETRY[label])
    if "/" in label:
        product, service = (part.strip() or None for part in label.split("/", 1))
        return ("service", product, service)
    return ("category", label)


def _given_logsources(row: dict) -> set:
    pipeline = row.get("pipeline") or {}
    vector = pipeline.get("attack_vector") or {}
    labels = [vector.get("primary_telemetry")]
    labels += [s.get("log_source") for s in vector.get("host_footprint") or [] if isinstance(s, dict)]
    labels += [s.get("log_source") for s in vector.get("payload_signatures") or [] if isinstance(s, dict)
               and s.get("log_source") != "none"][:10]
    keys = {logsource_key(label) for label in labels}
    keys |= {logsource_key(s) for s in pipeline.get("logsource_suggestions") or [] if isinstance(s, dict)}
    return keys - {None}


def _parent_values(pairs) -> set:
    return {v for f, v in pairs if f.startswith("parent")}


def case_funnel(row: dict, gold_rule: dict, report_text: str) -> dict:
    given = writer_inputs(row)
    rules = _rule_sets(row)
    gold_pairs = extract_detection_values(gold_rule.get("detection"))
    values = [value_step(v, report_text, given, row, rules) for v in sorted({v for _, v in gold_pairs})]
    expert_source = logsource_key(gold_rule.get("logsource") or {})
    final_sources = [logsource_key((_rule(t) or {}).get("logsource") or {}) for t in row.get("rules_yaml") or []]
    out = {"rule_id": row.get("rule_id"), "title": row.get("title"), "values": values,
           "logsource": {"given": expert_source in _given_logsources(row),
                         "in_a_final_rule": expert_source in final_sources,
                         "first_rule": bool(final_sources) and final_sources[0] == expert_source},
           "flagged": bool((row.get("contamination") or {}).get("flagged"))}
    gold_parents = _parent_values(gold_pairs)
    if not any(f.startswith("parent") for f, _ in gold_pairs):
        out["parent"] = {"expert_uses_parent": False}
        return out
    vector = (row.get("pipeline") or {}).get("attack_vector") or {}
    has_parent = lambda sets: any(f.startswith("parent") for pairs in sets for f, _ in pairs)  # noqa: E731
    final_parents = {v for pairs in rules["final"] for v in _parent_values(pairs)}
    out["parent"] = {
        "expert_uses_parent": True,
        "given": any(isinstance(s, dict) and s.get("action") == "starts"
                     and logsource_key(s.get("log_source")) == ("category", "process_creation")
                     for s in vector.get("host_footprint") or []),
        "written": has_parent(rules["pre"]) or has_parent(rules["first_pass"]),
        "final": has_parent(rules["final"]),
        "parent_value_in_final": any(value_matches(g, p) for g in gold_parents for p in final_parents),
    }
    return out


# --- over the run -----------------------------------------------------------------------------------------------------

def summarise(cases: list) -> dict:
    values = [v for c in cases for v in c["values"]]
    judged = [v for v in values if v["in_report"] is not None]
    held = [v for v in judged if v["in_report"]]
    steps = Counter(v["step"] for v in held)
    lost_at_writer = ("given, not written", "removed by review", "first answer only")
    parent = [c["parent"] for c in cases if c["parent"].get("expert_uses_parent")]
    per_case = [[v for v in c["values"] if v["in_report"]] for c in cases]
    return {
        "cases": len(cases),
        "values": {
            "expert_values": len(values), "not_judged": len(values) - len(judged),
            "in_report": len(held), "out_of_reach": len(judged) - len(held),
            "out_of_reach_in_final_rule": sum(v["in_final_rule"] for v in judged if not v["in_report"]),
            "steps": {s: steps.get(s, 0) for s in STEPS},
            "given_by": {g: sum(v["given"] == g for v in held) for g in GIVEN_BY + (None,)},
            # how the values of each step had been given (only the pairs that occur; "nothing" = not given)
            "given_by_step": {s: dict(Counter(v["given"] or "nothing" for v in held if v["step"] == s))
                              for s in STEPS if steps.get(s)},
            "lost_before_writer": steps.get("not given", 0),
            "lost_at_or_after_writer": sum(steps.get(s, 0) for s in lost_at_writer),
            "in_final_rule_not_given": sum(v["step"] == "in a final rule" and not v["given"] for v in held),
            "in_first_rule": sum(v["first_rule"] for v in held),
            "cases_with_values_in_report": sum(1 for vs in per_case if vs),
            "cases_losing_one_before_writer": sum(any(v["step"] == "not given" for v in vs) for vs in per_case),
            "cases_losing_one_at_or_after_writer": sum(any(v["step"] in lost_at_writer for v in vs)
                                                       for vs in per_case),
        },
        "logsource": {"cases": len(cases), **{k: sum(c["logsource"][k] for c in cases)
                                              for k in ("given", "in_a_final_rule", "first_rule")},
                      "given_in_no_final_rule": sum(c["logsource"]["given"] and not c["logsource"]["in_a_final_rule"]
                                                    for c in cases)},
        "parent": {"cases": len(parent), **{k: sum(p[k] for p in parent)
                                            for k in ("given", "written", "final", "parent_value_in_final")}},
        "flagged": [c["rule_id"] for c in cases if c.get("flagged")],
    }


def print_report(s: dict, cases: list, listing: bool) -> None:
    v = s["values"]
    print(f"{s['cases']} cases; expert values {v['expert_values']} ({v['not_judged']} under {MIN_CHARS} characters, "
          f"not judged); in the report {v['in_report']}, out of reach {v['out_of_reach']} "
          f"(of those in a final rule anyway: {v['out_of_reach_in_final_rule']})")
    print("Of the expert values the report holds, the furthest step reached:")
    for step in STEPS:
        print(f"  {step:20s} {v['steps'][step]:4d}")
    print(f"  lost before the writer (not given) {v['lost_before_writer']}; lost at the writer or after "
          f"{v['lost_at_or_after_writer']}; in a final rule without being given {v['in_final_rule_not_given']}; "
          f"in the first rule {v['in_first_rule']}")
    print(f"  how given: {v['given_by']}")
    for step, split in v["given_by_step"].items():
        print(f"    {step}: {split}")
    print(f"  cases: with values in the report {v['cases_with_values_in_report']}; losing one before the writer "
          f"{v['cases_losing_one_before_writer']}; losing one at the writer or after "
          f"{v['cases_losing_one_at_or_after_writer']}")
    ls = s["logsource"]
    print(f"Log source: given {ls['given']}/{ls['cases']}; in some final rule {ls['in_a_final_rule']}; the first "
          f"rule's {ls['first_rule']}; given but in no final rule {ls['given_in_no_final_rule']}")
    p = s["parent"]
    print(f"Parent process ({p['cases']} expert rules use one): given (a 'starts' step in process_creation) "
          f"{p['given']}; written {p['written']}; in a final rule {p['final']}; the expert's parent value in one "
          f"{p['parent_value_in_final']}")
    print(f"contamination-flagged cases (included): {s['flagged']}")
    if listing:
        for c in cases:
            held = [x for x in c["values"] if x["in_report"]]
            print(f"\n{c['rule_id'][:8]} {str(c['title'])[:60]}  log source given {c['logsource']['given']}, "
                  f"in a final rule {c['logsource']['in_a_final_rule']}")
            for x in held:
                print(f"    {x['step']:20s} given by {str(x['given']):16s} {x['value'][:70]}")


def load_rows(path: Path, scope: Optional[str] = None) -> list:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [r for r in rows if r.get("rules_yaml") is not None and (not scope or in_scope(r, scope))]


def funnel_cases(rows: list) -> list:
    """`case_funnel` for each row, against its expert rule and its report's text."""
    from eval.rule_health import _report_text, load_inputs
    from eval.run_eval import load_github_manifest
    with contextlib.redirect_stdout(io.StringIO()):
        cases, _, _, _ = load_inputs([REPO / "eval" / "manifest.jsonl"])
        url_map = load_github_manifest(REPO / "eval" / "github_manifest.jsonl")
    results = []
    for row in rows:
        gold = yaml.safe_load((REPO / row["rule_path"]).read_text(encoding="utf-8"))
        text = _report_text(cases[row["rule_id"]], url_map) if row["rule_id"] in cases else ""
        results.append(case_funnel(row, gold, text))
    return results


def main(argv: list = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("results", type=Path)
    parser.add_argument("--scope", choices=sorted(SCOPES), default=None)
    parser.add_argument("--list", action="store_true", help="each case's values and their steps")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    results = funnel_cases(load_rows(args.results, args.scope))
    s = summarise(results)
    print_report(s, results, args.list)
    if args.out:
        args.out.write_text(json.dumps({"summary": s, "cases": results}, indent=1) + "\n", encoding="utf-8")
        print(f"\nwritten: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
