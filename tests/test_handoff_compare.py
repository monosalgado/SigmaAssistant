"""eval/handoff_compare.py: Change 62's mechanism measures read from two versions' rows, as fixed in its plan (log
2026-11-11 night): of the expert values the report holds, those in a final rule, paired by value (exact McNemar),
also without named cases and per case (exact sign test); the descriptive secondary measures; and B's evidence-list
record. Offline: the hand-off measure's case results are built here; no model, no saved run."""

from __future__ import annotations

import pytest

from eval.compare_runs import mcnemar
from eval.handoff_compare import evidence_record, paired_values, resolve_ids, secondary


def _v(value, in_report=True, final=False, step=None, given=None):
    step = step or ("in a final rule" if final else "given, not written" if given else "not given")
    return {"value": value, "in_report": in_report, "in_final_rule": final, "step": step, "given": given}


def _case(rid, *values):
    return {"rule_id": rid, "values": list(values)}


# --- the primary: paired by value ---------------------------------------------------------------------------------

def test_values_pair_by_case_and_value_and_only_values_the_report_holds_count():
    a = [_case("r1", _v("x", final=True), _v("y"), _v("z", in_report=False, final=True), _v("ab", in_report=None)),
         _case("r2", _v("x"), _v("w"))]
    b = [_case("r1", _v("x"), _v("y", final=True), _v("z", in_report=False), _v("ab", in_report=None)),
         _case("r2", _v("x", final=True), _v("w", final=True))]
    out = paired_values(a, b)
    assert out["values"] == mcnemar([(True, False), (False, True), (False, True), (False, True)])
    assert out["values"]["only_a"] == 1 and out["values"]["only_b"] == 3 and out["values"]["n"] == 4
    assert out["cases"] == 2 and out["unpaired_values"] == 0 and out["cases_in_one_version_only"] == 0


def test_a_value_the_report_holds_in_one_version_only_is_counted_apart_not_tested():
    a = [_case("r1", _v("x", final=True), _v("y"))]
    b = [_case("r1", _v("x", final=True), _v("y", in_report=False))]
    out = paired_values(a, b)
    assert out["values"]["n"] == 1 and out["unpaired_values"] == 1


def test_a_case_in_one_version_only_is_left_out_and_counted():
    out = paired_values([_case("r1", _v("x")), _case("r2", _v("x"))], [_case("r1", _v("x", final=True))])
    assert out["cases"] == 1 and out["cases_in_one_version_only"] == 1 and out["values"]["only_b"] == 1


def test_named_cases_can_be_left_out_and_their_values_go_with_them():
    a = [_case("aaaa-1", _v("x")), _case("bbbb-2", _v("x"), _v("y"))]
    b = [_case("aaaa-1", _v("x", final=True)), _case("bbbb-2", _v("x", final=True), _v("y", final=True))]
    out = paired_values(a, b, without={"bbbb-2"})
    assert out["cases"] == 1 and out["values"]["only_b"] == 1 and out["left_out"] == ["bbbb-2"]


def test_a_case_is_named_by_a_prefix_of_its_id_that_names_one_case_only():
    ids = ["ad7085ac-92e4", "05164d17-8e11", "05164d99-0000"]
    assert resolve_ids(["ad7085ac"], ids) == {"ad7085ac-92e4"}
    with pytest.raises(ValueError):
        resolve_ids(["05164d"], ids)
    with pytest.raises(ValueError):
        resolve_ids(["ffffffff"], ids)


# --- the primary, per case ----------------------------------------------------------------------------------------------

def test_per_case_counts_cases_with_more_and_fewer_values_in_a_final_rule_with_an_exact_sign_test():
    a = [_case("r1", _v("x"), _v("y")), _case("r2", _v("x", final=True)), _case("r3", _v("x", final=True)),
         _case("r4", _v("x", in_report=False)), _case("r5", _v("x"), _v("y", final=True))]
    b = [_case("r1", _v("x", final=True), _v("y", final=True)), _case("r2", _v("x")),
         _case("r3", _v("x", final=True)), _case("r4", _v("x", in_report=False, final=True)),
         _case("r5", _v("x", final=True), _v("y"))]
    per = paired_values(a, b)["per_case"]
    assert per == {"cases_with_values": 4, "more_in_b": 1, "fewer_in_b": 1, "same": 2,
                   "p": mcnemar([(True, False), (False, True)])["p"]}


# --- the secondary (descriptive) ------------------------------------------------------------------------------------

def test_the_secondary_counts_values_given_not_written_and_the_indicator_values_in_a_final_rule():
    cases = [_case("r1", _v("x", given="indicator"), _v("y", final=True, given="indicator"),
                   _v("z", final=True, given="pattern"), _v("w", in_report=False, given="indicator"),
                   _v("u", step="removed by review", given="indicator"))]
    assert secondary(cases) == {"given_not_written": 1, "given_by_indicator": 3,
                                "given_by_indicator_in_final_rule": 1}


# --- B's record -------------------------------------------------------------------------------------------------------

def _row(rid, given, held, reasons):
    return {"rule_id": rid, "pipeline": {"evidence_list": {
        "given": [{"n": n, "from": f} for n, f in given], "left_out": 2, "in_final_rule": held,
        "reasons": {str(n): "why" for n in reasons}, "notes": ""}}}


def test_the_record_counts_items_held_given_a_reason_or_neither_reasons_read_from_json_keys():
    rows = [_row("r1", [(1, "pattern"), (2, "indicator"), (3, "indicator")], [1], [2, 1, 9]),
            _row("r2", [(1, "indicator")], [1], []), {"rule_id": "r3", "pipeline": {}}]
    out = evidence_record(rows)
    assert out == {"rows_with_record": 2, "items_given": 4, "from": {"pattern": 1, "indicator": 3},
                   "in_a_final_rule": 2, "reason_only": 1, "neither": 1, "cases_with_an_item_neither": 1,
                   "left_out_as_unlogged": 4}
