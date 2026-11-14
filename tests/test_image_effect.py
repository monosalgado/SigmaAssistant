"""eval/image_effect.py: Change 56's primary measure (plan 2026-11-09, updated 2026-11-12), fixed before the session.

- **Image cases:** the session's cases with at least one usable technical reading of an image on their pages.
- **Image-only expert values:** the expert rule's values (at least 6 characters) that the page text lacks and a
  reading holds (`eval/web_effect.py`'s definitions: `grounded`, `normalise_value`).
- **Primary, per version:** image cases whose first rule has at least one image-only expert value (`value_matches`),
  paired over the image cases, exact McNemar; any rule descriptive. Fewer than 5 image cases with any such value: the
  comparison cannot show the mechanism.
Offline: no model, no network.
"""

from __future__ import annotations

import yaml

from eval.image_effect import (compare, descriptive, found_in, image_cases, image_only_values, usable_text)

GOLD = {"detection": {"selection": {"CommandLine|contains": ["-enc SQBFAFgA", "whoami", "x.ps1"],
                                    "Image|endswith": "\\rundll32.exe",
                                    "TargetFilename|endswith": "\\AppData\\Local\\Temp\\stage2.dll"},
                      "filter_main": {"ParentImage|endswith": "\\explorer_only_in_filter.exe"},
                      "condition": "selection and not filter_main"}}


def _reading(url, status="read", technical=True, text="cmd.exe /c whoami"):
    return {"url": url, "status": status, "technical": technical, "transcription": text if technical else ""}


def _row(rid, *rules, **over):
    row = {"rule_id": rid, "rules_yaml": [yaml.safe_dump(r) for r in rules], "elapsed_s": 100.0, "pipeline": {}}
    row.update(over)
    return row


def _rule(*values):
    return {"title": "t", "detection": {"selection": {"CommandLine|contains": list(values)}, "condition": "selection"}}


def test_a_reading_counts_only_when_read_marked_technical_and_not_blank():
    assert usable_text(_reading("u", text="  rundll32.exe stage2.dll ```x```  ")) == "rundll32.exe stage2.dll '''x'''"
    assert usable_text(_reading("u", technical=False)) == ""
    assert usable_text(_reading("u", status="cut", technical=None)) == ""
    assert usable_text(_reading("u", status="missing", technical=None)) == ""
    assert usable_text(_reading("u", text="   ")) == ""


def test_image_cases_are_the_cases_with_a_usable_reading_of_one_of_their_images():
    readings = [_reading("u1"), _reading("u2", technical=False), _reading("u3", status="cut", technical=None),
                _reading("u4")]
    manifest = {"u1": {"cases": ["c1", "c2"]}, "u2": {"cases": ["c3"]}, "u3": {"cases": ["c4"]},
                "u4": {"cases": ["outside"]}}
    found = image_cases(readings, manifest, {"c1", "c2", "c3", "c4"})
    assert sorted(found) == ["c1", "c2"] and found["c1"] == ["cmd.exe /c whoami"]


def test_image_only_values_are_the_experts_values_the_page_lacks_and_a_reading_holds():
    report = "The actor ran whoami and then rundll32.exe on a DLL."
    readings = ["powershell -enc SQBFAFgA...", "C:\\Users\\x\\AppData\\Local\\Temp\\stage2.dll was written"]
    assert image_only_values(GOLD, report, readings) == ["-enc sqbfafga", "\\appdata\\local\\temp\\stage2.dll"]
    # in the page text already: not image-only; under 6 characters: not judged; in a filter: not a looked-for value
    more = readings + ["whoami", "run x.ps1", "C:\\Windows\\explorer_only_in_filter.exe"]
    assert image_only_values(GOLD, report, more) == ["-enc sqbfafga", "\\appdata\\local\\temp\\stage2.dll"]
    assert image_only_values(GOLD, report + " -enc SQBFAFgA", readings) == ["\\appdata\\local\\temp\\stage2.dll"]
    assert image_only_values(GOLD, report, ["nothing of the kind"]) == []


def test_a_value_is_found_by_a_rule_value_that_contains_it_first_rule_or_any():
    row = _row("c1", _rule("whoami"), _rule("powershell.exe -enc SQBFAFgA"))
    assert found_in(["-enc sqbfafga"], row) == []
    assert found_in(["-enc sqbfafga"], row, first_only=False) == ["-enc sqbfafga"]
    assert found_in(["-enc sqbfafga"], _row("c1", _rule("-enc SQBFAFgA"))) == ["-enc sqbfafga"]
    unreadable = {"rule_id": "c1", "rules_yaml": ["detection: [unclosed"]}
    assert found_in(["-enc sqbfafga"], unreadable) == []                         # an unreadable rule finds nothing


def _fixed(values_per_case: dict) -> dict:
    return {"cases": {rid: {"technical_readings": 1, "image_only_values": vals}
                      for rid, vals in values_per_case.items()}}


def test_the_primary_is_paired_over_the_image_cases_with_an_exact_mcnemar():
    fixed = _fixed({f"c{n}": [f"value_number_{n}"] for n in range(8)} | {"c8": []})
    a = {f"c{n}": _row(f"c{n}", _rule("unrelated")) for n in range(9)}
    a["c0"] = _row("c0", _rule("value_number_0"))                            # A has one case of its own
    b = {f"c{n}": _row(f"c{n}", _rule(f"value_number_{n}")) for n in range(7)} | {
        "c7": _row("c7", _rule("unrelated")), "c8": _row("c8", _rule("unrelated"))}
    out = compare(fixed, a, b)
    assert out["image_cases"] == 9 and out["with_image_only_values"] == 8 and out["can_show_the_mechanism"] is True
    assert out["first_rule"] == {"n": 9, "a_true": 1, "b_true": 7, "only_a": 0, "only_b": 6, "p": 0.03125}
    assert out["any_rule"]["b_true"] == 7
    assert out["values"] == {"image_only": 8, "found_a": 1, "found_b": 7}


def test_fewer_than_five_cases_with_image_only_values_cannot_show_the_mechanism():
    fixed = _fixed({"c1": ["value_one"], "c2": ["value_two"], "c3": [], "c4": ["value_four"], "c5": ["value_five"]})
    rows = {rid: _row(rid, _rule("x")) for rid in fixed["cases"]}
    assert compare(fixed, rows, rows)["can_show_the_mechanism"] is False


def test_only_cases_run_in_both_versions_are_paired_and_the_others_are_named():
    fixed = _fixed({"c1": ["value_one"], "c2": ["value_two"]})
    out = compare(fixed, {"c1": _row("c1", _rule("value_one"))},
                  {"c1": _row("c1", _rule("value_one")), "c2": _row("c2", _rule("value_two"))})
    assert out["first_rule"]["n"] == 1 and out["not_in_both"] == ["c2"]


def test_the_descriptive_measures_come_from_the_rows_own_records():
    record = {"chars_added": 1200, "reached_poc": ["u1", "u2"], "pages": [{"placed": 2}, {"placed": 1}]}
    b = {"c1": _row("c1", _rule("x"), elapsed_s=180.0, pipeline={"image_reading": record}),
         "c2": _row("c2", _rule("x"), elapsed_s=120.0, pipeline={})}
    a = {"c1": _row("c1", _rule("x"), elapsed_s=100.0), "c2": _row("c2", _rule("x"), elapsed_s=110.0)}
    out = descriptive(["c1", "c2"], a, b)
    assert out["c1"] == {"placed": 3, "chars_added": 1200, "reached_poc": 2, "elapsed_a": 100.0, "elapsed_b": 180.0}
    assert out["c2"]["placed"] == 0 and out["c2"]["chars_added"] == 0
