"""Offline tests for eval/attack_on_recording.py - R14, the real-attack test (protocol in the log 2026-11-12, before
the tool).

Attack events come from the recording alone: the processes descending from the entry process the user names, inside
the attack's time window, and the events those processes made. `conhost.exe` is listed, not counted. Caught = a rule
of level medium or higher matches a counted attack event (R12.5's definition). A rule an engine cannot run, or whose
kind of event the recording does not hold, is "not testable", never 0. The engines are never run here.
"""

from __future__ import annotations

import sqlite3
from types import SimpleNamespace

import pytest

from eval.attack_on_recording import (
    across,
    at_entry,
    attack_events,
    entry_processes,
    event_time,
    generation,
    judge,
    needed_event_ids,
    read_events,
    rule_sets,
    score_with_entry,
)


def _start(record, guid, parent, image, command="", time="2026-11-20 10:00:00.000"):
    return {"EventID": 1, "EventRecordID": record, "ProcessGuid": guid, "ParentProcessGuid": parent, "Image": image,
            "CommandLine": command, "UtcTime": time}


def _event(kind, record, guid, image, time="2026-11-20 10:00:05.000", **more):
    return {"EventID": kind, "EventRecordID": record, "ProcessGuid": guid, "Image": image, "UtcTime": time, **more}


SERVER = _start(10, "S", "P", r"C:\app\httpd.exe", "httpd -k start", time="2026-11-19 08:00:00.000")
EVENTS = [
    _start(1, "O", "P", r"C:\other\httpd.exe", "httpd -f other.conf", time="2026-11-19 07:00:00.000"),
    SERVER,
    _start(20, "A", "S", r"C:\Windows\System32\cmd.exe", "cmd /c step"),
    _start(21, "B", "A", r"C:\Windows\System32\conhost.exe", "conhost.exe 0xffffffff -ForceV1"),
    _start(22, "C", "A", r"C:\Windows\System32\whoami.exe", "whoami"),
    _event(3, 23, "C", r"C:\Windows\System32\whoami.exe"),
    _event(11, 24, "A", r"C:\Windows\System32\cmd.exe"),
    {"EventID": 10, "EventRecordID": 25, "SourceProcessGuid": "C", "UtcTime": "2026-11-20 10:00:06.000"},
    _start(30, "X", "P", r"C:\Windows\System32\svchost.exe", "svchost -k netsvcs"),
    _start(40, "L", "S", r"C:\Windows\System32\cmd.exe", "cmd /c later", time="2026-11-21 09:00:00.000"),
]


# --- the entry process --------------------------------------------------------------------------------------------------

def test_the_entry_process_is_named_by_its_program_and_a_part_of_its_command_line():
    assert [e["EventRecordID"] for e in entry_processes(EVENTS, image="httpd.exe")] == [1, 10]
    assert [e["EventRecordID"] for e in entry_processes(EVENTS, image="HTTPD.EXE", cmdline="-K START")] == [10]


def test_the_entry_process_can_be_named_by_the_record_number_of_its_start():
    assert [e["EventRecordID"] for e in entry_processes(EVENTS, records=[30])] == [30]
    assert entry_processes(EVENTS, records=[23]) == []          # not a process start


def test_no_way_of_naming_the_entry_process_is_an_error():
    with pytest.raises(ValueError):
        entry_processes(EVENTS)


def _child(record, guid, parent, image, parent_image, parent_command, command=""):
    return {**_start(record, guid, parent, image, command), "ParentImage": parent_image,
            "ParentCommandLine": parent_command}


# A log cleared while the server runs: the server's own start is not in the recording, only the processes it started.
CLEARED = [
    _child(50, "A", "S", r"C:\Windows\System32\cmd.exe", r"C:\app\httpd.exe", "httpd -k start", "cmd /c step"),
    _child(51, "B", "A", r"C:\Windows\System32\whoami.exe", r"C:\Windows\System32\cmd.exe", "cmd /c step", "whoami"),
    _child(52, "C", "S", r"C:\Windows\System32\cmd.exe", r"C:\app\httpd.exe", "httpd -k start", "cmd /c second"),
    _child(53, "D", "O", r"C:\Windows\System32\cmd.exe", r"C:\other\httpd.exe", "httpd -f other.conf", "cmd /c other"),
    _event(3, 54, "S", r"C:\app\httpd.exe"),
    _event(3, 55, "B", r"C:\Windows\System32\whoami.exe"),
]


def test_an_entry_process_started_before_the_recording_is_read_from_the_processes_it_started():
    """Its program and command line are the `ParentImage` and `ParentCommandLine` of its children's starts; it has
    no record number, and the starts that name it are kept."""
    found = entry_processes(CLEARED, image="httpd.exe", cmdline="-k start")
    assert [(e["ProcessGuid"], e["EventRecordID"], e["named_by"]) for e in found] == [("S", None, [50, 52])]
    assert found[0]["Image"] == r"C:\app\httpd.exe" and found[0]["CommandLine"] == "httpd -k start"
    assert [e["ProcessGuid"] for e in entry_processes(CLEARED, image="HTTPD.EXE")] == ["S", "O"]
    assert entry_processes(CLEARED, image="java.exe") == []


def test_an_entry_process_whose_start_is_in_the_recording_is_found_once_by_that_start():
    events = [SERVER, _child(20, "A", "S", r"C:\Windows\System32\cmd.exe", r"C:\app\httpd.exe", "httpd -k start")]
    found = entry_processes(events, image="httpd.exe", cmdline="-k start")
    assert [e["EventRecordID"] for e in found] == [10] and "named_by" not in found[0]
    assert [e["EventRecordID"] for e in entry_processes(EVENTS, image="httpd.exe")] == [1, 10]   # as before


def test_attack_events_follow_an_entry_process_that_started_before_the_recording():
    attack = attack_events(CLEARED, entry_processes(CLEARED, image="httpd.exe", cmdline="-k start"))
    assert attack["entries"] == [] and attack["entries_before_recording"] == [[50, 52]]
    assert attack["processes"] == 3 and attack["counted"] == [50, 51, 52, 55]      # 53: another server; 54: its own


def test_an_entry_process_with_its_start_in_the_recording_has_none_before_it():
    assert attack_events(EVENTS, [SERVER])["entries_before_recording"] == []


# --- the attack events ---------------------------------------------------------------------------------------------------

def test_attack_events_are_the_events_of_the_entry_processs_descendants_and_not_its_own():
    attack = attack_events(EVENTS, [SERVER])
    assert attack["entries"] == [10] and attack["processes"] == 4
    assert [e["record_id"] for e in attack["events"]] == [20, 21, 22, 23, 24, 25, 40]
    assert 10 not in attack["counted"] and 30 not in attack["counted"] and 1 not in attack["counted"]


def test_events_of_other_kinds_belong_to_the_process_that_made_them():
    attack = attack_events(EVENTS, [SERVER])
    kinds = {e["record_id"]: e["event_id"] for e in attack["events"]}
    assert kinds[23] == 3 and kinds[24] == 11 and kinds[25] == 10      # 25 has only a source process


def test_conhost_is_listed_and_not_counted():
    attack = attack_events(EVENTS, [SERVER])
    assert attack["conhost"] == [21] and 21 not in attack["counted"]


def test_an_event_that_names_only_its_source_program_is_read_by_it():
    """A process-access event (kind 10) has no `Image`, only `SourceImage`: one made by conhost is not counted."""
    events = EVENTS + [
        {"EventID": 10, "EventRecordID": 26, "SourceProcessGuid": "B", "UtcTime": "2026-11-20 10:00:06.000",
         "SourceImage": r"C:\Windows\System32\conhost.exe"},
        {"EventID": 10, "EventRecordID": 27, "SourceProcessGuid": "A", "UtcTime": "2026-11-20 10:00:06.000",
         "SourceImage": r"C:\Windows\System32\cmd.exe"}]
    attack = attack_events(events, [SERVER])
    assert attack["conhost"] == [21, 26] and 27 in attack["counted"] and 26 not in attack["counted"]
    assert {e["record_id"]: e["program"] for e in attack["events"]}[27] == "cmd.exe"


def test_the_entry_processs_own_events_are_listed_and_never_counted():
    """The protocol: the entry process itself is not an attack event. Its own events of other kinds (a connection the
    server accepts) are kept apart, so that a rule matching them can be shown."""
    events = EVENTS + [_event(3, 60, "S", r"C:\app\httpd.exe"), _event(3, 61, "O", r"C:\other\httpd.exe"),
                       _event(13, 62, "S", r"C:\app\httpd.exe", time="2026-11-21 09:00:00.000")]
    attack = attack_events(events, [SERVER])
    assert attack["entry_events"] == [60, 62]                          # not its start (10), not the other server's
    assert not set(attack["entry_events"]) & set(attack["counted"])
    windowed = attack_events(events, [SERVER], start="2026-11-20 09:00:00", end="2026-11-20 11:00:00")
    assert windowed["entry_events"] == [60]


WINDOW = {"start": "2026-11-20 09:00:00", "end": "2026-11-20 11:00:00"}


def test_the_time_window_picks_the_processes_the_entry_process_started_inside_it():
    """R14 (the TeamCity recording): a server starts ordinary programs all through a recording. The window says which of the
    processes it started are the attack's; the processes descending from those follow."""
    attack = attack_events(EVENTS, [SERVER], **WINDOW)
    assert attack["counted"] == [20, 22, 23, 24, 25] and attack["outside_window"] == 1
    assert attack["processes"] == 3                                    # A, its conhost and C; not the later L
    assert attack_events(EVENTS, [SERVER])["processes"] == 4           # no window: every descendant, as before
    assert attack["entries"] == [10]                                   # the entry process may have started earlier


def test_an_attack_processs_events_count_whenever_they_were_written():
    """The window picks processes, not events: a shell that ends after the window, a network event whose own clock
    is behind (the lab VM's are, by a constant) and a program the shell starts later are still the attack's."""
    events = EVENTS + [
        _event(5, 26, "A", r"C:\Windows\System32\cmd.exe", time="2026-11-20 12:30:00.000"),
        _event(3, 27, "C", r"C:\Windows\System32\whoami.exe", time="2026-11-20 08:22:40.000"),
        _start(28, "D", "C", r"C:\Windows\System32\net.exe", "net user", time="2026-11-20 12:00:00.000")]
    attack = attack_events(events, [SERVER], **WINDOW)
    assert attack["counted"] == [20, 22, 23, 24, 25, 26, 27, 28] and attack["processes"] == 4
    assert attack["outside_window"] == 1


def test_a_process_started_inside_the_window_by_an_ordinary_child_is_not_the_attacks():
    """A program the server started before the window is ordinary; what it does or starts during the window is too."""
    events = EVENTS + [
        _start(50, "M", "S", r"C:\app\worker.exe", "worker", time="2026-11-20 08:00:00.000"),
        _start(51, "N", "M", r"C:\Windows\System32\cmd.exe", "cmd /c dir", time="2026-11-20 10:00:02.000"),
        _event(11, 52, "M", r"C:\app\worker.exe", time="2026-11-20 10:00:03.000")]
    attack = attack_events(events, [SERVER], **WINDOW)
    assert attack["counted"] == [20, 22, 23, 24, 25] and attack["outside_window"] == 4       # 40, 50, 51, 52
    assert attack_events(events, [SERVER])["counted"] == [20, 22, 23, 24, 25, 40, 50, 51, 52]


def test_the_window_is_read_from_the_time_an_event_was_written():
    """On the lab VM a network or DNS event's `UtcTime` is behind the time it was written by a constant; the other
    kinds agree. One clock is read: the written time (`SystemTime`), and `UtcTime` where an event has no other."""
    assert event_time({"UtcTime": "2026-11-20 08:22:40.000",
                       "SystemTime": "2026-11-20T10:00:05.123456Z"}) == "2026-11-20 10:00:05"
    behind = {**_event(3, 60, "S", r"C:\app\httpd.exe", time="2026-11-20 08:22:40.000"),
              "SystemTime": "2026-11-20T10:00:05.000000Z"}
    ahead = {**_event(3, 61, "S", r"C:\app\httpd.exe", time="2026-11-20 10:00:05.000"),
             "SystemTime": "2026-11-20T08:00:00.000000Z"}
    attack = attack_events(EVENTS + [behind, ahead], [SERVER], **WINDOW)
    assert attack["entry_events"] == [60]
    late_start = {**_start(70, "Q", "S", r"C:\Windows\System32\cmd.exe", "cmd /c x", time="2026-11-20 10:30:00.000"),
                  "SystemTime": "2026-11-20T11:30:00.000000Z"}
    assert 70 not in attack_events(EVENTS + [late_start], [SERVER], **WINDOW)["counted"]


def test_an_event_without_a_time_is_outside_a_window_and_kept_without_one():
    events = [SERVER, {**_start(20, "A", "S", r"C:\x\cmd.exe"), "UtcTime": None}]
    assert attack_events(events, [SERVER])["counted"] == [20]
    assert attack_events(events, [SERVER], start="2026-11-20 09:00:00")["counted"] == []


def test_the_events_time_is_read_from_either_field_in_one_form():
    assert event_time({"UtcTime": "2026-11-20 10:00:05.123"}) == "2026-11-20 10:00:05"
    assert event_time({"UtcTime": None, "SystemTime": "2026-11-20T10:00:05.123456Z"}) == "2026-11-20 10:00:05"
    assert event_time({}) is None


# --- reading the recording ---------------------------------------------------------------------------------------------

def test_events_are_read_with_the_columns_the_recording_has(tmp_path):
    def runner(command, cwd=None, **kwargs):
        con = sqlite3.connect(str(tmp_path / "work" / "events.db"))
        con.execute("CREATE TABLE logs (EventID TEXT, EventRecordID TEXT, ProcessGuid TEXT, Image TEXT, UtcTime TEXT, "
                    "SourceProcessGUID TEXT)")
        con.execute("INSERT INTO logs VALUES ('10', '7', NULL, NULL, '2026-11-20 10:00:00.000', 'G')")
        con.commit()
        con.close()
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    events = read_events(tmp_path / "z", tmp_path / "rec.evtx", tmp_path / "work", runner)
    assert events == [{"EventID": 10, "EventRecordID": 7, "ProcessGuid": None, "ParentProcessGuid": None,
                       "Image": None, "CommandLine": None, "UtcTime": "2026-11-20 10:00:00.000", "SystemTime": None,
                       "SourceProcessGuid": "G", "ParentImage": None, "ParentCommandLine": None,
                       "SourceImage": None}]


# --- one rule -------------------------------------------------------------------------------------------------------------

ATTACK = {"counted": [20, 22, 23], "conhost": [21]}


def _result(status="ran", ids=(), zircolite="ran", same=True):
    engine = {"status": status, "matched": len(ids) if status == "ran" else None,
              "record_ids": sorted(ids) if status == "ran" else None, "reason": ""}
    return {"rule_file": "r.yml", "rule_id": "id-1", "title": "T", "hayabusa": engine,
            "zircolite": {"status": zircolite}, "same_events": same if status == "ran" else None}


def test_a_rule_is_split_into_counted_conhost_and_other_events():
    row = judge(_result(ids=[5, 20, 21, 23]), "high", ATTACK, present={1, 3}, needed=[1])
    assert row["status"] == "ran" and row["matched"] == 4
    assert row["on_attack"] == [20, 23] and row["on_conhost"] == [21] and row["other_events"] == 1


def test_a_rules_matches_on_the_entry_processs_own_events_are_shown_and_do_not_catch():
    attack = {**ATTACK, "entry_events": [60, 62]}
    row = judge(_result(ids=[5, 60]), "high", attack, present={1, 3}, needed=[3])
    assert row["on_entry"] == [60] and row["on_attack"] == [] and row["other_events"] == 1    # 5; 60 is not "other"
    summary = generation([row], attack)
    assert summary["caught"] is False and summary["rules_on_entry_events"] == 1
    assert judge(_result(ids=[20]), "high", ATTACK, present={1}, needed=[1])["on_entry"] == []
    assert judge(_result(status="not converted"), "high", attack, present={1}, needed=None)["on_entry"] is None


def test_a_rule_the_engine_could_not_run_is_not_testable_never_zero():
    row = judge(_result(status="not converted"), "high", ATTACK, present={1}, needed=None)
    assert row["status"] == "not testable: not converted" and row["matched"] is None and row["on_attack"] is None


def test_a_rule_on_a_kind_of_event_the_recording_does_not_hold_is_not_testable():
    row = judge(_result(ids=[]), "high", ATTACK, present={1, 5}, needed=[3])
    assert row["status"] == "not testable: the recording holds no event [3]" and row["matched"] is None
    assert judge(_result(ids=[]), "high", ATTACK, present={1, 5}, needed=[1])["status"] == "ran"
    assert judge(_result(ids=[]), "high", ATTACK, present={1, 5}, needed=None)["status"] == "ran"     # not known


def test_the_baselines_matches_go_with_the_rule():
    row = judge(_result(ids=[20]), "high", ATTACK, present={1}, needed=[1], baseline=_result(ids=[1, 2, 3]))
    assert row["baseline_status"] == "ran" and row["baseline_matched"] == 3
    row = judge(_result(ids=[20]), "high", ATTACK, present={1}, needed=[1], baseline=_result(status="tool error"))
    assert row["baseline_status"] == "tool error" and row["baseline_matched"] is None
    assert judge(_result(ids=[20]), "high", ATTACK, present={1}, needed=[1])["baseline_status"] is None


def test_the_kinds_of_event_a_rule_needs_come_from_its_converted_copy(tmp_path):
    copy = tmp_path / "copy.yml"
    copy.write_text("title: T\ndetection:\n    process_creation:\n        EventID: 1\n        Channel: Sysmon\n"
                    "    selection:\n        Image|endswith: x.exe\n    condition: process_creation and selection\n")
    assert needed_event_ids(copy) == [1]
    copy.write_text("title: T\ndetection:\n    registry:\n        EventID: [12, 13]\n        Channel: Sysmon\n"
                    "    selection:\n        TargetObject: x\n    condition: registry and selection\n")
    assert needed_event_ids(copy) == [12, 13]
    copy.write_text("title: T\ndetection:\n    selection:\n        Image: x\n    condition: selection\n")
    assert needed_event_ids(copy) is None
    assert needed_event_ids(tmp_path / "missing.yml") is None


# --- a generation, and the generations together -------------------------------------------------------------------------

def _row(level="high", on_attack=(), status="ran", baseline=0):
    ran = status == "ran"
    return {"status": status, "level": level, "on_attack": list(on_attack) if ran else None,
            "baseline_matched": baseline}


def test_a_generation_is_caught_by_a_rule_of_medium_or_higher_on_a_counted_event():
    out = generation([_row(on_attack=[22]), _row(on_attack=[20, 22]), _row(status="not testable: not converted")],
                     ATTACK)
    assert out == {"rules": 3, "ran": 2, "not_testable": 1, "caught": True, "counted_matched": [20, 22],
                   "counted": 3, "earliest": 20, "below_medium_on_attack": 0, "rules_matching_baseline": 0,
                   "rules_on_entry_events": 0, "matched_at_entry": False, "entry_matched": []}


def test_a_match_below_medium_or_with_no_level_does_not_catch_and_is_shown():
    out = generation([_row(level="low", on_attack=[20]), _row(level=None, on_attack=[22]),
                      _row(level="medium", on_attack=[], baseline=4)], ATTACK)
    assert out["caught"] is False and out["counted_matched"] == [] and out["earliest"] is None
    assert out["below_medium_on_attack"] == 2 and out["rules_matching_baseline"] == 1


def test_the_headline_is_caught_in_most_generations():
    assert across([{"caught": True}, {"caught": True}, {"caught": False}]) == \
        {"generations": 3, "caught_in": 2, "caught_in_most": True, "matched_at_entry_in": 0,
         "matched_at_entry_in_most": False}
    assert across([{"caught": True}, {"caught": False}, {"caught": False}])["caught_in_most"] is False
    assert across([{"caught": True}]) == {"generations": 1, "caught_in": 1, "caught_in_most": True,
                                          "matched_at_entry_in": 0, "matched_at_entry_in_most": False}
    assert across([]) == {"generations": 0, "caught_in": 0, "caught_in_most": False, "matched_at_entry_in": 0,
                          "matched_at_entry_in_most": False}


# --- the second count: matched at the entry (the user, 2026-11-27) ------------------------------------------------------

def test_the_second_count_is_a_rule_of_medium_or_higher_on_the_entry_processs_own_events():
    attack = {**ATTACK, "entry_events": [60, 62]}
    high = judge(_result(ids=[5, 60]), "high", attack, present={1, 3}, needed=[3])
    low = judge(_result(ids=[62]), "low", attack, present={1, 3}, needed=[3])
    out = generation([high, low], attack)
    assert out["matched_at_entry"] is True and out["entry_matched"] == [60]       # the low rule's 62 is left out
    assert out["caught"] is False and out["rules_on_entry_events"] == 2           # both still shown
    out = generation([low], attack)
    assert out["matched_at_entry"] is False and out["entry_matched"] == []
    assert at_entry([high]) is True and at_entry([low]) is False and at_entry([]) is False


def test_the_second_count_is_reported_beside_caught_and_never_added_to_it():
    attack = {**ATTACK, "entry_events": [60]}
    catching = judge(_result(ids=[20]), "medium", attack, present={1}, needed=[1])
    out = generation([catching], attack)
    assert out["caught"] is True and out["matched_at_entry"] is False
    gens = [{"caught": True, "matched_at_entry": False}, {"caught": False, "matched_at_entry": True},
            {"caught": False, "matched_at_entry": True}]
    assert across(gens) == {"generations": 3, "caught_in": 1, "caught_in_most": False, "matched_at_entry_in": 2,
                            "matched_at_entry_in_most": True}


def test_the_packs_rules_get_the_second_count_too():
    attack = {**ATTACK, "entry_events": [60]}
    rule = {"title": "T", "level": "high", "rule_file": None, "count": 4, "record_ids": [20, 21, 60, 99],
            "no_record_id": 0}
    row = score_with_entry("r-1", rule, attack)
    assert row["on_attack"] == [20] and row["on_conhost"] == [21] and row["on_entry"] == [60]
    assert row["other_events"] == 1                                                # 99; 60 is not "other"
    assert at_entry([row]) is True
    assert at_entry([score_with_entry("r-2", {**rule, "level": "informational"}, attack)]) is False
    assert score_with_entry("r-3", rule, ATTACK)["on_entry"] == []                  # no entry events listed


# --- the rule sets --------------------------------------------------------------------------------------------------------

RULE = "title: {t}\nlogsource:\n    category: process_creation\n    product: windows\ndetection:\n    selection:\n" \
       "        Image|endswith: x.exe\n    condition: selection\nlevel: high\n"


def test_a_generations_rules_come_from_the_cases_row_and_a_saved_set_from_its_folder(tmp_path):
    import json
    rows = tmp_path / "gen1.jsonl"
    rows.write_text(json.dumps({"rule_id": "other", "rules_yaml": [RULE.format(t="no")]}) + "\n" +
                    json.dumps({"rule_id": "case-1", "rules_yaml": [RULE.format(t="a"), "not: [a rule"]}) + "\n")
    folder = tmp_path / "saved"
    folder.mkdir()
    (folder / "rule_1.yml").write_text(RULE.format(t="s"))
    sets = rule_sets([("gen1", rows)], "case-1", [("saved", folder)], [], tmp_path / "work")
    assert [(s["kind"], s["label"], len(s["rules"])) for s in sets] == [("generation", "gen1", 2), ("saved", "saved", 1)]
    assert sets[0]["rules"][0]["path"] and sets[0]["rules"][1]["path"] is None
    assert sets[0]["rules"][1]["note"].startswith("does not parse")
    assert sets[1]["rules"][0]["path"].endswith("rule_1.yml")


def test_a_rows_file_without_the_case_is_an_error_and_a_single_row_needs_no_case(tmp_path):
    import json
    rows = tmp_path / "gen1.jsonl"
    rows.write_text(json.dumps({"rule_id": "case-1", "rules_yaml": [RULE.format(t="a")]}) + "\n")
    assert len(rule_sets([("gen1", rows)], None, [], [], tmp_path / "w")[0]["rules"]) == 1
    with pytest.raises(ValueError):
        rule_sets([("gen1", rows)], "case-2", [], [], tmp_path / "w2")
