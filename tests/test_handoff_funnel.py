"""eval/handoff_funnel.py: where the expert rule's values, log source and parent process are lost between the
report, what the rule writer is given, what it writes and the final rules (definitions in the log, 2026-11-11
evening, before the tool). Offline: rows built here; no model, no saved run."""

from __future__ import annotations

from eval.handoff_funnel import case_funnel, logsource_key, summarise, value_step, writer_inputs


def _rule(category, selection: dict, title="T"):
    lines = "\n".join(f"        {field}: '{value}'" for field, value in selection.items())
    return (f"title: {title}\nlogsource:\n    category: {category}\n    product: windows\ndetection:\n"
            f"    selection:\n{lines}\n    condition: selection\n")


GOLD = {"logsource": {"category": "process_creation", "product": "windows"},
        "detection": {"selection": {"ParentImage|endswith": "\\node.exe",
                                    "Image|endswith": ["\\cmd.exe", "\\powershell.exe"]},
                      "filter_x": {"CommandLine|contains": "harmless-filter-value"},
                      "condition": "selection and not filter_x"}}


def _row(sigs=(), footprint=(), indicators=(), summary="An attack.", incidental=(), pre=(), first_pass=None,
         final=(), suggestions=()):
    return {"rule_id": "r1", "rules_yaml": list(final),
            "pipeline": {"attack_vector": {"initial_access_vector": "HTTP request", "primary_telemetry": "webserver",
                                           "payload_signatures": list(sigs), "host_footprint": list(footprint),
                                           "incidental_artifacts": list(incidental)},
                         "indicators": list(indicators), "attack_summary": summary, "ttp_mappings": [],
                         "logsource_suggestions": list(suggestions), "pre_review_rules": list(pre),
                         "first_pass_rules": first_pass}}


# --- what the rule writer is given ---------------------------------------------------------------------------------

def test_a_pattern_marked_as_recorded_by_no_log_source_is_not_given_as_a_pattern():
    row = _row(sigs=[{"pattern": "shown-pattern", "where": "process_cmdline", "log_source": "process_creation",
                      "log_source_on_table": True, "derived_from": "quote one"},
                     {"pattern": "hidden-pattern", "where": "network_payload", "log_source": "none",
                      "log_source_on_table": False, "derived_from": "quote two"}])
    given = writer_inputs(row)
    assert "shown-pattern" in given["pattern"] and "hidden-pattern" not in given["pattern"]
    assert "hidden-pattern" not in given["description"] and "quote one" in given["description"]


def test_footprint_steps_indicators_descriptions_and_the_do_not_use_list_are_kept_apart():
    row = _row(footprint=[{"log_source": "process_creation", "actor": "node.exe", "action": "starts",
                           "target": "cmd.exe", "derived_from": "the server starts a shell"}],
               indicators=[{"value": "evil.example.com", "type": "domain", "context": "the C2 host"}],
               summary="The server runs commands.", incidental=[{"value": "Pwn2Own", "reason": "a conference"}])
    given = writer_inputs(row)
    assert "node.exe" in given["footprint"] and "the server starts a shell" in given["footprint"]
    assert "evil.example.com" in given["indicator"] and "the c2 host" in given["description"].lower()
    assert "The server runs commands." in given["description"]
    assert "Pwn2Own" in given["do_not_use"] and "Pwn2Own" not in given["description"]


# --- one value ------------------------------------------------------------------------------------------------------

def _step(value, report="the report mentions node.exe and cmd.exe", row=None, first_rule=None):
    row = row or _row()
    return value_step(value, report, writer_inputs(row), row, first_rule)


def test_a_value_in_the_report_that_the_writer_is_not_given_is_lost_before_the_writer():
    out = _step("node.exe")
    assert out["in_report"] is True and out["given"] is None and out["step"] == "not given"


def test_a_value_given_but_in_no_rule_the_writer_wrote_is_lost_at_the_writer():
    row = _row(indicators=[{"value": "node.exe", "type": "process"}], pre=[_rule("process_creation", {"Image": "x.exe"})],
               final=[_rule("process_creation", {"Image": "x.exe"})])
    out = _step("node.exe", row=row)
    assert out["given"] == "indicator" and out["step"] == "given, not written"


def test_a_value_the_writer_wrote_and_review_removed_is_lost_at_review():
    row = _row(indicators=[{"value": "node.exe"}], pre=[_rule("process_creation", {"ParentImage": "C:\\node.exe"})],
               final=[_rule("process_creation", {"Image": "x.exe"})])
    assert _step("node.exe", row=row)["step"] == "removed by review"


def test_a_value_only_in_the_first_answer_is_lost_at_the_regeneration():
    row = _row(indicators=[{"value": "node.exe"}], pre=[_rule("process_creation", {"Image": "x.exe"})],
               first_pass=[_rule("process_creation", {"ParentImage": "C:\\node.exe"})],
               final=[_rule("process_creation", {"Image": "x.exe"})])
    assert _step("node.exe", row=row)["step"] == "first answer only"


def test_a_value_in_a_final_rule_is_kept_and_the_first_rule_is_read_apart():
    final = [_rule("process_creation", {"Image": "x.exe"}), _rule("process_creation", {"ParentImage": "C:\\node.exe"})]
    row = _row(footprint=[{"log_source": "process_creation", "actor": "node.exe", "action": "starts", "target": "cmd"}],
               pre=final, final=final)
    out = _step("node.exe", row=row)
    assert out["step"] == "in a final rule" and out["given"] == "footprint" and out["first_rule"] is False


def test_how_a_value_was_given_takes_the_most_direct_way():
    row = _row(sigs=[{"pattern": "node.exe", "log_source": "process_creation", "log_source_on_table": True}],
               footprint=[{"log_source": "process_creation", "actor": "node.exe", "action": "starts"}],
               indicators=[{"value": "node.exe"}])
    assert _step("node.exe", row=row)["given"] == "pattern"
    assert _step("cmd.exe", row=_row(summary="it starts cmd.exe", incidental=["cmd.exe"]))["given"] == "description"
    assert _step("cmd.exe", row=_row(incidental=["cmd.exe"]))["given"] == "do not use only"


def test_a_value_the_report_does_not_hold_is_out_of_reach_and_noted_when_a_rule_has_it_anyway():
    final = [_rule("process_creation", {"Image": "C:\\Windows\\powershell.exe"})]
    out = _step("powershell.exe", report="nothing about it", row=_row(pre=final, final=final))
    assert out["in_report"] is False and out["step"] == "out of reach" and out["in_final_rule"] is True


def test_a_value_shorter_than_3_characters_is_not_judged():
    assert _step("\\ab")["step"] is None


# --- the case -------------------------------------------------------------------------------------------------------

def test_the_log_source_key_reads_rules_suggestions_and_telemetry_labels_alike():
    assert logsource_key({"category": "Process_Creation", "product": "windows"}) == ("category", "process_creation")
    assert logsource_key({"product": "windows", "service": "security"}) == ("service", "windows", "security")
    assert logsource_key("windows/security") == ("service", "windows", "security")
    assert logsource_key("process_creation") == ("category", "process_creation")
    assert logsource_key("webserver_access_log") == ("category", "webserver")


def test_a_case_reads_its_values_log_source_and_parent_process():
    final = [_rule("webserver", {"cs-uri-query": "x"}), _rule("process_creation", {"ParentImage": "C:\\app\\node.exe",
                                                                                   "Image": "C:\\Windows\\cmd.exe"})]
    row = _row(footprint=[{"log_source": "process_creation", "actor": "node.exe", "action": "starts",
                           "target": "cmd.exe"}], pre=final, final=final)
    out = case_funnel(row, GOLD, "node.exe starts cmd.exe and powershell.exe")
    steps = {v["value"]: v["step"] for v in out["values"]}
    assert steps == {"\\node.exe": "in a final rule", "\\cmd.exe": "in a final rule",
                     "\\powershell.exe": "not given"}
    assert "harmless-filter-value" not in steps
    assert out["logsource"] == {"given": True, "in_a_final_rule": True, "first_rule": False}
    assert out["parent"] == {"expert_uses_parent": True, "given": True, "written": True, "final": True,
                             "parent_value_in_final": True}


def test_a_case_without_a_parent_field_in_the_expert_rule_is_not_read_for_the_parent():
    gold = {"logsource": {"category": "file_event"}, "detection": {"sel": {"TargetFilename|endswith": ".lnk"},
                                                                   "condition": "sel"}}
    assert case_funnel(_row(), gold, "")["parent"] == {"expert_uses_parent": False}


def test_the_summary_counts_each_step_over_the_values_the_report_holds():
    final = [_rule("process_creation", {"ParentImage": "C:\\node.exe"})]
    row = _row(indicators=[{"value": "cmd.exe"}], pre=final, final=final)
    cases = [case_funnel(row, GOLD, "node.exe cmd.exe")]
    s = summarise(cases)
    assert s["values"]["in_report"] == 2 and s["values"]["out_of_reach"] == 1
    assert s["values"]["steps"] == {"not given": 0, "given, not written": 1, "removed by review": 0,
                                    "first answer only": 0, "in a final rule": 1}
    assert s["values"]["lost_before_writer"] == 0 and s["values"]["lost_at_or_after_writer"] == 1
    assert s["values"]["in_final_rule_not_given"] == 1 and s["values"]["out_of_reach_in_final_rule"] == 0
    assert s["values"]["given_by_step"] == {"given, not written": {"indicator": 1}, "in a final rule": {"nothing": 1}}
    assert s["logsource"]["cases"] == 1 and s["parent"]["cases"] == 1


# --- Change 62's rows ---------------------------------------------------------------------------------------------------

def test_with_change_62s_record_only_the_listed_items_count_as_given():
    row = _row(sigs=[{"pattern": "whoami /priv", "log_source": "process_creation", "derived_from": "it runs whoami"}],
               indicators=[{"value": "grb_net.exe", "type": "process", "context": "the scanner"},
                           {"value": "evil.example.com", "type": "domain", "context": "the C2 host"}])
    row["pipeline"]["evidence_list"] = {"given": [{"n": 1, "from": "pattern", "value": "whoami /priv"},
                                                  {"n": 2, "from": "indicator", "value": "grb_net.exe"}],
                                        "left_out": 1, "in_final_rule": [], "reasons": {}}
    given = writer_inputs(row)
    assert "grb_net.exe" in given["indicator"] and "evil.example.com" not in given["indicator"]
    assert "the c2 host" not in given["description"].lower() and "the scanner" in given["description"]
    assert "whoami /priv" in given["pattern"]


def test_the_harness_keeps_change_62s_record_in_the_row():
    from eval.run_eval import DIAGNOSIS_FIELDS
    assert "evidence_list" in DIAGNOSIS_FIELDS
