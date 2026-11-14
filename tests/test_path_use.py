"""eval/path_use.py: Change 64's measure (plan in the log, 2026-11-14; the hive-name amendment logged before the
build), fixed before the build and before any reading.

- **A path item:** an evidence item given to the rule writer (`pipeline.evidence_list.given`) whose string, read as
  `indicator_use` reads it, has no `://` and no `[.]`; begins with a drive letter and `:\\`, with `\\`, with `/`,
  with `%` or with a registry hive name and `\\`; and has at least two parts when split at `\\` and `/`.
- **Its state against the final rules** (exclusions skipped): kept (`indicator_use`'s matching); cut to the file
  name (not kept, and a rule value with its leading `\\` or `/` removed equals the item's last part); in no rule.
- **Per case:** of the path items a final rule uses (kept or cut), the share kept.
- **Two runs:** that share paired over the cases where both use a path item (mean difference, bootstrap 95% CI,
  met when entirely above 0); cases with a cut path and cases with a kept path, paired exact McNemar.
Offline: no model, no network.
"""

from __future__ import annotations

import yaml

from eval.path_use import (CUT, KEPT, NO_RULE, SKELETON_PLACEHOLDERS, case_paths, compare, path_parts, path_state,
                           placeholder_rules, summarise)

FULL = "C:\\Windows\\Temp\\svchost.exe"


def _rule(*values, field="TargetFilename|endswith", **selections):
    detection = {"selection": {field: list(values)}, "condition": "selection"}
    detection.update(selections)
    return {"title": "t", "detection": detection}


def _row(rid, items, *rules, record=True):
    row = {"rule_id": rid, "rules_yaml": [yaml.safe_dump(r) for r in rules], "pipeline": {}}
    if record:
        row["pipeline"]["evidence_list"] = {"given": [{"n": n, "from": "indicator", "value": v}
                                                      for n, v in enumerate(items, 1)]}
    return row


def _values(*rules):
    from backend.pipeline.indicator_use import _detection_values
    return [v for r in rules for v in _detection_values(yaml.safe_dump(r))]


def test_a_path_item_begins_as_a_path_and_has_at_least_two_parts():
    assert path_parts(FULL) == ["c:", "windows", "temp", "svchost.exe"]
    assert path_parts("C:\\\\Users\\\\Public\\\\a.dll") == ["c:", "users", "public", "a.dll"]   # a doubled backslash
    assert path_parts("\\\\10.0.0.1\\share\\evil.dll") == ["10.0.0.1", "share", "evil.dll"]
    assert path_parts("/tmp/.x/run.sh") == ["tmp", ".x", "run.sh"]
    assert path_parts("%AppData%\\Install\\Host.exe") == ["%appdata%", "install", "host.exe"]
    assert path_parts("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce") == [
        "hkcu", "software", "microsoft", "windows", "currentversion", "runonce"]
    assert path_parts("HKEY_LOCAL_MACHINE\\SOFTWARE\\NetWire") == ["hkey_local_machine", "software", "netwire"]


def test_other_strings_are_not_path_items():
    for value in ("svchost.exe", "\\svchost.exe", "/webshell", "/",            # one part: a name, not a path
                  "https://example.com/a/b.exe", "hxxp://example.com/a/b", "example[.]com/a/b.exe",
                  "schtasks /run /tn \\Microsoft\\Windows\\x", "net user /domain",  # a command line, not begun as a path
                  "HKLMSOFTWARE", "hkfoo\\bar", "sekurlsa::logonpasswords", "", None):
        assert path_parts(value) is None, value


def test_kept_is_the_matching_indicator_use_has():
    assert path_state(FULL, _values(_rule(FULL))) == KEPT
    assert path_state(FULL, _values(_rule("C:\\Windows\\Temp\\svchost.exe -k netsvcs", field="CommandLine"))) == KEPT
    # the drive letter left out: the rule value is inside the item and at least half as long
    assert path_state(FULL, _values(_rule("\\Windows\\Temp\\svchost.exe"))) == KEPT
    assert path_state("HKCU\\Software\\NetWire", _values(_rule("\\Software\\NetWire", field="TargetObject"))) == KEPT


def test_cut_is_the_file_name_alone_and_no_rule_is_neither():
    assert path_state(FULL, _values(_rule("\\svchost.exe"))) == CUT
    assert path_state(FULL, _values(_rule("svchost.exe", field="Image|contains"))) == CUT
    assert path_state("/var/tmp/.cache/update.sh", _values(_rule("/update.sh"))) == CUT
    assert path_state(FULL, _values(_rule("\\lsass.exe"))) == NO_RULE
    assert path_state(FULL, []) == NO_RULE
    assert path_state("svchost.exe", _values(_rule("\\svchost.exe"))) is None            # not a path item


def test_a_file_name_at_least_half_the_path_counts_as_kept():
    """The matching's rule, kept as fixed: the measure undercounts cuts, the same way for every version."""
    assert path_state("/tmp/x.sh", _values(_rule("/x.sh"))) == KEPT        # 5 of 9 characters
    assert path_state("/tmp/x.sh", _values(_rule("x.sh"))) == CUT          # 4 of 9


def test_exclusions_and_unreadable_rules_hold_nothing():
    rule = _rule("\\other.exe", filter_main={"TargetFilename|endswith": FULL})
    rule["detection"]["condition"] = "selection and not filter_main"
    assert path_state(FULL, _values(rule)) == NO_RULE
    row = _row("c1", [FULL])
    row["rules_yaml"] = ["detection: [unclosed"]
    assert case_paths(row)["in_no_rule"] == 1


def test_a_case_counts_its_path_items_by_state_and_the_share_kept_of_those_used():
    row = _row("c1", [FULL, "C:\\ProgramData\\a\\b.dll", "/etc/cron.d/job", "whoami", "evil[.]com/a/b"],
               _rule("\\svchost.exe"), _rule("\\ProgramData\\a\\b.dll", field="ImageLoaded|endswith"))
    out = case_paths(row)
    assert (out["evidence_items"], out["path_items"]) == (5, 3)
    assert (out["kept"], out["cut"], out["in_no_rule"]) == (1, 1, 1)
    assert out["share_kept"] == 0.5
    assert [(i["n"], i["state"]) for i in out["items"]] == [(1, CUT), (2, KEPT), (3, NO_RULE)]


def test_no_path_used_gives_no_share_and_no_record_gives_no_case():
    assert case_paths(_row("c1", [FULL, "whoami"], _rule("whoami", field="CommandLine|contains")))["share_kept"] is None
    assert case_paths(_row("c1", ["whoami"], _rule("whoami")))["path_items"] == 0
    assert case_paths(_row("c1", [FULL], _rule(FULL), record=False)) is None


def test_the_summary_pools_the_counts_and_counts_the_cases():
    cases = [case_paths(r) for r in (
        _row("c1", [FULL, "/a/b/c.sh"], _rule("\\svchost.exe", "/a/b/c.sh")),        # one cut, one kept
        _row("c2", [FULL], _rule(FULL)),                                              # kept
        _row("c3", [FULL], _rule("\\lsass.exe")),                                     # in no rule
        _row("c4", ["whoami"], _rule("whoami")))]                                     # no path item
    s = summarise(cases)
    assert (s["cases"], s["evidence_items"], s["path_items"]) == (4, 5, 4)
    assert (s["kept"], s["cut"], s["in_no_rule"]) == (2, 1, 1)
    assert (s["cases_with_a_path_item"], s["cases_using_a_path"], s["cases_with_a_cut_path"],
            s["cases_with_a_kept_path"]) == (3, 2, 1, 2)
    assert s["mean_share_kept"] == 0.75 and s["pooled_share_kept"] == 2 / 3


def _cases(rows):
    return {r["rule_id"]: case_paths(r) for r in rows}


def test_the_primary_is_paired_over_the_cases_where_both_versions_use_a_path():
    cut, kept, none = _rule("\\svchost.exe"), _rule(FULL), _rule("\\lsass.exe")
    a = _cases([_row("c1", [FULL], cut), _row("c2", [FULL], cut), _row("c3", [FULL], kept),
                _row("c4", [FULL], none), _row("c5", [FULL], cut), _row("c6", [FULL], kept)])
    b = _cases([_row("c1", [FULL], kept), _row("c2", [FULL], kept), _row("c3", [FULL], kept),
                _row("c4", [FULL], kept), _row("c5", [FULL], cut)])
    out = compare(a, b)
    assert out["cases_in_both"] == 5 and out["not_in_both"] == ["c6"]
    primary = out["share_kept"]
    assert (primary["n"], primary["mean_a"], primary["mean_b"], primary["diff"]) == (4, 0.25, 0.75, 0.5)
    assert (primary["better"], primary["worse"], primary["same"]) == (2, 0, 2)
    assert primary["ci"][0] == 0.0 and out["primary_met"] is False             # the interval touches 0: not met
    assert out["cut_path"] == {"n": 5, "a_true": 3, "b_true": 1, "only_a": 2, "only_b": 0, "p": 0.5}
    assert out["kept_path"] == {"n": 5, "a_true": 1, "b_true": 4, "only_a": 0, "only_b": 3, "p": 0.25}
    assert out["guard_fails"] is False
    assert out["pooled"] == {"a": {"kept": 1, "cut": 3, "in_no_rule": 1}, "b": {"kept": 4, "cut": 1, "in_no_rule": 0}}


def test_the_primary_is_met_only_when_the_interval_is_entirely_above_zero():
    cut, kept = _rule("\\svchost.exe"), _rule(FULL)
    a = _cases([_row(f"c{n}", [FULL], cut) for n in range(6)])
    b = _cases([_row(f"c{n}", [FULL], kept) for n in range(6)])
    out = compare(a, b)
    assert out["share_kept"]["ci"] == (1.0, 1.0) and out["primary_met"] is True
    assert compare(b, a)["primary_met"] is False
    assert compare(a, a)["primary_met"] is False and compare(a, a)["share_kept"]["diff"] == 0.0


def test_the_guard_fails_when_fewer_cases_keep_a_path_at_p_under_005():
    kept, none = _rule(FULL), _rule("\\lsass.exe")
    a = _cases([_row(f"c{n}", [FULL], kept) for n in range(6)])
    b = _cases([_row(f"c{n}", [FULL], none) for n in range(6)])
    out = compare(a, b)
    assert out["kept_path"]["p"] == 0.03125 and out["guard_fails"] is True
    assert out["share_kept"]["n"] == 0 and out["primary_met"] is False        # B uses no path: nothing to pair
    assert compare(b, a)["guard_fails"] is False


def test_a_final_rule_holding_a_placeholder_of_the_example_is_counted():
    """Watched with Change 64 (expected 0): the example is a skeleton, and a copied placeholder is a copied example."""
    copied = _rule("\\<folder>\\<folder>\\<file name>")
    clean = _rule("\\Windows\\Temp\\svchost.exe", "C:\\Users\\<user>\\x.exe")    # the report's own angle brackets
    row = _row("c1", [FULL], copied, clean, {"title": "<What the rule detects>", "detection": {}})
    assert placeholder_rules(row) == 2
    assert case_paths(row)["placeholder_rules"] == 2
    s = summarise([case_paths(row), case_paths(_row("c2", [FULL], clean))])
    assert (s["rules_with_placeholder_text"], s["cases_with_placeholder_text"]) == (2, 1)
    assert all(p == p.lower() and p.startswith("<") and p.endswith(">") for p in SKELETON_PLACEHOLDERS)
