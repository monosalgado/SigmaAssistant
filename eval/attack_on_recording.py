#!/usr/bin/env python3
"""R14, the real-attack test (protocol fixed in the log 2026-11-12, before this tool): rules run on the recording of
an attack the user ran in the lab. It makes R12.5's tool (`pack_on_recording`, the ActiveMQ recording) general.

**Attack events** come from the recording alone, before any rule. The user names the entry process, the program the
attack comes in through (its program name and a part of its command line, or the record number of its start). The
attack events are the Sysmon events of every process descending from it through `ParentProcessGuid`, and the events
of other kinds those processes made (their `ProcessGuid`, or `SourceProcessGuid` where an event has only that). The
entry process itself is not one. `conhost.exe` stays listed but does not count: Windows starts one for console
programs, benign ones too.
A time window (`--start`, `--end`, UTC) picks the processes, not the events: the attack's processes are those the
entry process started inside the window and every process descending from them, and all their events count, whenever
they were written. It is for a server that also starts ordinary programs during the recording. The window is read
from the time an event was written.
An entry process that started before the recording begins (a log cleared while the server runs) is read from the
starts of the processes it started, which carry its program, command line and id. The entry process's own events of
other kinds (a connection the server accepts) are not attack events; a rule's matches on them are shown apart
(`on_entry`) and never make it "caught".

**Matched at the entry** (the second count, the user's decision of 2026-11-27): a rule of level medium or higher
matches one of the entry process's own events (inside the window, when there is one). It is reported beside "caught"
for every set, the pack included, over the generations too, and is never added to it.

**Caught** = a rule of level medium or higher matches a counted attack event (R12.5's definition). Hayabusa, with the
settings R12.2 validated, gives the result; Zircolite (R11.3) runs the same rule as a cross-check. Each rule runs on
its own. A rule that does not parse, that an engine cannot run, or whose Sysmon copy asks for a kind of event the
recording does not hold, is **not testable**, never 0 matches. Other events a rule matches are listed, never called
false positives; its matches on the **baseline** recording (the same VM, ordinary use, no attack) are the noise
measure.

Rule sets: a generation's final rules (`--rows`, one file per generation of the same report), a folder of saved rules
(`--rules`), the corpus case's expert rule (`--expert`), and Hayabusa's own pack (`--pack`). Over the generations:
caught in how many, and in most of them (2 of 3).

This version reads one Sysmon export per attack. A rule with no Sysmon copy (a Security-log or PowerShell-log rule)
is not testable here; other channels are added when the first recording with them exists (the protocol fixes their
attack events in a log entry first).

Descriptive: the recordings are the user's lab captures (local, not in git); only counts, record numbers, process
names and rule titles are written.

Usage:
    .venv/bin/python eval/attack_on_recording.py --evtx <attack.evtx> --entry-image <program> [--entry-cmdline <part>]
        [--entry-record N ...] [--start "YYYY-MM-DD HH:MM:SS" --end "..."] [--baseline <baseline.evtx>]
        [--rows <label> <rows.jsonl> ...] [--case <rule id>] [--rules <label> <folder> ...] [--expert <rule.yml> ...]
        [--pack] --out <file.jsonl>
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Optional

import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from eval.compare_engines import compare_rule  # noqa: E402
from eval.pack_on_recording import (  # noqa: E402
    CAUGHT_LEVELS,
    LEVELS,
    NOT_COUNTED,
    SIGMA,
    caught,
    events_database,
    run_pack,
    score,
)
from eval.rules_on_recording import case_row, rules_of, write_rules  # noqa: E402
from eval.validate_hayabusa import (  # noqa: E402
    CONVERTER_DIR,
    HAYABUSA_BINARY,
    HAYABUSA_DIR,
    convert_rules,
    environment as hayabusa_environment,
)
from eval.validate_zircolite import ZIRCOLITE_DIR, environment as zircolite_environment  # noqa: E402

# The event fields the attack definition reads; a recording that lacks one gives None for it.
COLUMNS = ("EventID", "EventRecordID", "ProcessGuid", "ParentProcessGuid", "Image", "CommandLine", "UtcTime",
           "SystemTime", "SourceProcessGuid", "ParentImage", "ParentCommandLine", "SourceImage")


# --- the recording --------------------------------------------------------------------------------------------------------

def read_events(zdir, evtx, workdir, runner=subprocess.run) -> list:
    """Every event of the recording with the fields above, from Zircolite's database (no event filter)."""
    con = sqlite3.connect(str(events_database(zdir, evtx, workdir, runner)))
    con.row_factory = sqlite3.Row
    try:
        have = {str(r[1]).lower(): str(r[1]) for r in con.execute("PRAGMA table_info(logs)")}
        for needed in ("eventid", "eventrecordid"):
            if needed not in have:
                raise RuntimeError(f"the recording's events have no {needed} field")
        picked = [(name, have[name.lower()]) for name in COLUMNS if name.lower() in have]
        rows = con.execute("SELECT " + ", ".join(f'"{actual}" AS "{name}"' for name, actual in picked)
                           + " FROM logs").fetchall()
    finally:
        con.close()
    return [{**dict.fromkeys(COLUMNS), **dict(r), "EventID": int(r["EventID"]),
             "EventRecordID": int(r["EventRecordID"])} for r in rows]


def _program(event: dict) -> str:
    """The program that made the event: its `Image`, or its `SourceImage` where an event has only that (process
    access)."""
    return str(event.get("Image") or event.get("SourceImage") or "").rsplit("\\", 1)[-1]


def event_time(event: dict) -> Optional[str]:
    """`YYYY-MM-DD HH:MM:SS` (UTC): the time the event was written (`SystemTime`), else Sysmon's own `UtcTime`.

    On the lab VM a network or DNS event's `UtcTime` is behind the time it was written by a constant (about 36 and
    97 minutes in two recordings) while every other kind agrees within seconds, so one clock is read for a window."""
    raw = event.get("SystemTime") or event.get("UtcTime")
    return str(raw).replace("T", " ")[:19] if raw else None


def entry_processes(events: list, image: str = None, cmdline: str = None, records=None) -> list:
    """The process starts the user names as the attack's entry: by record number, or by program name and a part of
    the command line (case ignored).

    An entry process that started before the recording begins has no start in it (a log cleared while the server
    runs). It is then read from the starts of the processes it started, which carry its program, command line and
    id (`ParentImage`, `ParentCommandLine`, `ParentProcessGuid`): one entry per such process, with no record number
    and the record numbers of the starts that name it (`named_by`)."""
    starts = [e for e in events if e["EventID"] == 1]
    if records:
        wanted = {int(r) for r in records}
        return [e for e in starts if e["EventRecordID"] in wanted]
    if not image:
        raise ValueError("name the entry process: its program, or the record number of its start")

    def named(path, command) -> bool:
        return (str(path or "").rsplit("\\", 1)[-1].lower() == image.lower()
                and (not cmdline or cmdline.lower() in str(command or "").lower()))

    found = [e for e in starts if named(e.get("Image"), e.get("CommandLine"))]
    seen = {e["ProcessGuid"] for e in found}
    before = {}
    for e in sorted(starts, key=lambda e: e["EventRecordID"]):
        parent = e.get("ParentProcessGuid")
        if parent and parent not in seen and named(e.get("ParentImage"), e.get("ParentCommandLine")):
            entry = before.setdefault(parent, {**dict.fromkeys(COLUMNS), "ProcessGuid": parent,
                                               "Image": e.get("ParentImage"),
                                               "CommandLine": e.get("ParentCommandLine"), "named_by": []})
            entry["named_by"].append(e["EventRecordID"])
    return found + list(before.values())


def attack_events(events: list, entries: list, start: str = None, end: str = None) -> dict:
    """The attack, from the recording alone: the events of the entry processes' descendants.

    A time window picks the processes, not the events. A server starts ordinary programs all through a recording, so
    with a window the attack's processes are those an entry process started inside it and every process descending
    from them; all the events of those processes are the attack's, whenever they were written (a shell that ends
    after the window, a connection written late). With no window every descendant is the attack's."""
    roots = {e["ProcessGuid"] for e in entries}
    children, started = defaultdict(set), {}
    for event in events:
        if event["EventID"] == 1:
            children[event.get("ParentProcessGuid")].add(event["ProcessGuid"])
            started[event["ProcessGuid"]] = event

    def inside(event: dict) -> bool:
        if not start and not end:
            return True
        when = event_time(event)
        return bool(when) and (not start or when >= start[:19]) and (not end or when <= end[:19])

    def descending(parents) -> set:
        found, waiting = set(), list(parents)
        while waiting:
            for child in children[waiting.pop()] - found - roots:
                found.add(child)
                waiting.append(child)
        return found

    first = {child for root in roots for child in children[root] - roots if inside(started[child])}
    tree = first | descending(first)

    def maker(event: dict):
        return event.get("ProcessGuid") or event.get("SourceProcessGuid")

    everyone = descending(roots)
    picked = sorted((e for e in events if maker(e) in tree), key=lambda e: e["EventRecordID"])
    rows = [{"record_id": e["EventRecordID"], "event_id": e["EventID"], "program": _program(e),
             "counts": _program(e).lower() != NOT_COUNTED} for e in picked]
    # The entry process's own events of other kinds: not attack events (the protocol), kept apart to be shown.
    own = sorted(e["EventRecordID"] for e in events if e["EventID"] != 1 and inside(e) and maker(e) in roots)
    return {"entries": sorted(e["EventRecordID"] for e in entries if e.get("EventRecordID") is not None),
            "entries_before_recording": sorted(e["named_by"] for e in entries if e.get("EventRecordID") is None),
            "processes": len(tree), "events": rows, "entry_events": own,
            "counted": [r["record_id"] for r in rows if r["counts"]],
            "conhost": [r["record_id"] for r in rows if not r["counts"]],
            "outside_window": sum(1 for e in events if maker(e) in everyone - tree)}


# --- one rule -------------------------------------------------------------------------------------------------------------

def needed_event_ids(converted_path) -> Optional[list]:
    """The Sysmon event kinds a rule's converted copy asks for (the block the converter adds, with `Channel` and
    `EventID`); None when the copy cannot be read or names none."""
    try:
        doc = yaml.safe_load(Path(converted_path).read_text(encoding="utf-8")) or {}
        ids = set()
        for block in (doc.get("detection") or {}).values():
            if isinstance(block, dict) and "Channel" in block and "EventID" in block:
                value = block["EventID"]
                ids.update(int(v) for v in (value if isinstance(value, list) else [value]))
    except (OSError, yaml.YAMLError, TypeError, ValueError):
        return None
    return sorted(ids) or None


def judge(result: dict, level, attack: dict, present, needed, baseline: dict = None) -> dict:
    """One rule's row: Hayabusa's matches split into counted attack events, conhost and other events."""
    engine = result["hayabusa"]
    base = {"rule_file": result["rule_file"], "rule_id": result["rule_id"], "title": result["title"], "level": level,
            "needs_events": needed, "zircolite_status": result["zircolite"]["status"],
            "same_events": result["same_events"],
            "baseline_status": baseline["hayabusa"]["status"] if baseline else None,
            "baseline_matched": baseline["hayabusa"]["matched"] if baseline else None}
    if engine["status"] != "ran":
        status = f"not testable: {engine['status']}"
    elif needed and not set(needed) & set(present):
        status = f"not testable: the recording holds no event {list(needed)}"
    else:
        status = "ran"
    if status != "ran":
        return {**base, "status": status, "matched": None, "on_attack": None, "on_conhost": None,
                "other_events": None, "on_entry": None}
    scored = score(result["rule_id"], {"title": result["title"], "level": level, "rule_file": result["rule_file"],
                                       "count": engine["matched"], "record_ids": engine["record_ids"],
                                       "no_record_id": 0}, attack)
    on_entry = sorted(set(attack.get("entry_events") or []).intersection(engine["record_ids"]))
    return {**base, "status": "ran", "matched": scored["matched"], "on_attack": scored["on_attack"],
            "on_conhost": scored["on_conhost"], "other_events": scored["other_events"] - len(on_entry),
            "on_entry": on_entry}


def at_entry(rows: list) -> bool:
    """The second count: a rule of level medium or higher matches one of the entry process's own events. Reported
    beside `caught`, never added to it."""
    return any(r.get("level") in CAUGHT_LEVELS and r.get("on_entry") for r in rows)


def score_with_entry(rule_id: str, rule: dict, attack: dict) -> dict:
    """`score` for a pack rule, with its matches on the entry process's own events (`on_entry`) taken out of its other
    events, as `judge` does for a set's rule."""
    row = score(rule_id, rule, attack)
    on_entry = sorted(set(attack.get("entry_events") or []).intersection(rule["record_ids"]))
    return {**row, "on_entry": on_entry, "other_events": row["other_events"] - len(on_entry)}


def generation(rows: list, attack: dict) -> dict:
    ran = [r for r in rows if r["status"] == "ran"]
    hit = sorted({i for r in ran if r["level"] in CAUGHT_LEVELS for i in r["on_attack"]})
    return {"rules": len(rows), "ran": len(ran), "not_testable": len(rows) - len(ran), "caught": caught(ran),
            "counted_matched": hit, "counted": len(attack["counted"]), "earliest": hit[0] if hit else None,
            "below_medium_on_attack": sum(1 for r in ran if r["level"] not in CAUGHT_LEVELS and r["on_attack"]),
            "rules_matching_baseline": sum(1 for r in rows if (r.get("baseline_matched") or 0) > 0),
            "rules_on_entry_events": sum(1 for r in ran if r.get("on_entry")),
            "matched_at_entry": at_entry(ran),
            "entry_matched": sorted({i for r in ran if r["level"] in CAUGHT_LEVELS for i in r.get("on_entry") or []})}


def across(generations: list) -> dict:
    """Over the generations of one report: caught in how many, and in most of them (2 of 3); the same for the second
    count, matched at the entry, kept apart."""
    hits = sum(bool(g["caught"]) for g in generations)
    entry = sum(bool(g.get("matched_at_entry")) for g in generations)
    return {"generations": len(generations), "caught_in": hits, "caught_in_most": 2 * hits > len(generations),
            "matched_at_entry_in": entry, "matched_at_entry_in_most": 2 * entry > len(generations)}


# --- the rule sets --------------------------------------------------------------------------------------------------------

def rule_sets(rows_args, case, folders, experts, work) -> list:
    """[{kind, label, rules: [{index, path, note}]}]: each generation's final rules (written one per file with a
    fresh id, as `rules_on_recording` does), each saved folder's rule files, the expert rules."""
    sets = []
    for label, path in rows_args or []:
        if case:
            row = case_row(path, case)
        else:
            rows = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
            row = rows[0] if len(rows) == 1 else None
        if row is None:
            raise ValueError(f"{path}: no row for the case (name it with --case)")
        sets.append({"kind": "generation", "label": label,
                     "rules": write_rules(rules_of(row), Path(work) / "rules" / label, label)})
    for label, folder in folders or []:
        files = sorted(Path(folder).glob("*.yml"))
        sets.append({"kind": "saved", "label": label,
                     "rules": [{"index": i, "path": str(f), "note": ""} for i, f in enumerate(files, 1)]})
    if experts:
        sets.append({"kind": "expert", "label": "expert",
                     "rules": [{"index": i, "path": str(f), "note": ""} for i, f in enumerate(experts, 1)]})
    return sets


def _level(path) -> Optional[str]:
    try:
        return (yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}).get("level")
    except (OSError, yaml.YAMLError):
        return None


def _show(row: dict) -> str:
    return (f"    {str(row['level']):9} {row['status'][:58]:58} attack {str(row['on_attack']):22} entry "
            f"{str(row.get('on_entry')):14} other "
            f"{str(row['other_events']):>6} baseline {str(row['baseline_matched']):>5} same events "
            f"{str(row['same_events']):5} | {str(row['title'])[:60]}")


def main(argv: list = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--evtx", type=Path, required=True, help="the attack's Sysmon export")
    parser.add_argument("--entry-image", default=None)
    parser.add_argument("--entry-cmdline", default=None)
    parser.add_argument("--entry-record", type=int, action="append", default=None)
    parser.add_argument("--start", default=None, help='UTC, "YYYY-MM-DD HH:MM:SS"')
    parser.add_argument("--end", default=None)
    parser.add_argument("--baseline", type=Path, default=None)
    parser.add_argument("--rows", nargs=2, action="append", default=[], metavar=("LABEL", "ROWS"))
    parser.add_argument("--case", default=None, help="the report's case id in the rows files")
    parser.add_argument("--rules", nargs=2, action="append", default=[], metavar=("LABEL", "FOLDER"))
    parser.add_argument("--expert", type=Path, action="append", default=[])
    parser.add_argument("--pack", action="store_true", help="Hayabusa's own rule pack too, as in R12.5")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--work", type=Path, default=None)
    parser.add_argument("--zircolite", type=Path, default=ZIRCOLITE_DIR)
    parser.add_argument("--hayabusa", type=Path, default=HAYABUSA_DIR)
    parser.add_argument("--binary", default=HAYABUSA_BINARY)
    parser.add_argument("--converter", type=Path, default=CONVERTER_DIR)
    args = parser.parse_args(argv)
    evtx = args.evtx.resolve()
    baseline = args.baseline.resolve() if args.baseline else None
    work = (args.work or Path(tempfile.mkdtemp(prefix="attack_on_recording_"))).resolve()
    zdir, hdir = args.zircolite.resolve(), args.hayabusa.resolve()
    env = {"zircolite": zircolite_environment(args.zircolite, SIGMA),
           "hayabusa": hayabusa_environment(args.hayabusa, args.binary, args.converter, SIGMA)}
    print(f"Zircolite {env['zircolite']['zircolite_version']}; Hayabusa {env['hayabusa']['hayabusa_version']}, rules "
          f"{env['hayabusa']['hayabusa_rules_commit']}; work folder {work}")

    events = read_events(zdir, evtx, work / "events")
    entries = entry_processes(events, args.entry_image, args.entry_cmdline, args.entry_record)
    attack = attack_events(events, entries, args.start, args.end)
    kinds = dict(sorted(Counter(e["EventID"] for e in events).items()))
    print(f"{evtx.name}: {len(events)} events {kinds}; entry process starts {attack['entries']}; entry processes "
          f"started before the recording, by the starts that name them {attack['entries_before_recording']}; "
          f"{attack['processes']} processes, {len(attack['events'])} attack events, {len(attack['counted'])} counted, "
          f"conhost {attack['conhost']}, events of its other descendants (outside the window) "
          f"{attack['outside_window']}; window {[args.start, args.end]}; the entry process's own "
          f"events (shown, never counted) {attack['entry_events']}")
    for event in attack["events"]:
        print(f"  {event['record_id']} event {event['event_id']} {event['program']}"
              f"{'' if event['counts'] else ' (not counted)'}")
    if not attack["counted"]:
        print("No attack events found: nothing to measure.")
        return 1

    report = {"environment": env, "recording": evtx.name, "baseline": baseline.name if baseline else None,
              "events": len(events), "event_ids": kinds, "window": [args.start, args.end], "attack": attack,
              "sets": {}}
    rows_out = []
    for group in rule_sets(args.rows, args.case, args.rules, args.expert, work):
        label = group["label"]
        paths = [Path(r["path"]) for r in group["rules"] if r["path"]]
        converted, _ = convert_rules(args.converter, paths, work / "convert" / label)
        rows = []
        for rule in group["rules"]:
            if not rule["path"]:
                rows.append({"rule_file": None, "rule_id": None, "title": None, "level": None, "needs_events": None,
                             "zircolite_status": None, "same_events": None, "baseline_status": None,
                             "baseline_matched": None, "status": f"not testable: {rule['note']}", "matched": None,
                             "on_attack": None, "on_conhost": None, "other_events": None, "on_entry": None})
                continue
            path = Path(rule["path"])
            result = compare_rule(path, evtx, converted, zdir, hdir, args.binary, work / "runs" / label)
            on_baseline = (compare_rule(path, baseline, converted, zdir, hdir, args.binary,
                                        work / "baseline" / label) if baseline else None)
            copy = converted.get(result["rule_id"])
            rows.append(judge(result, _level(path), attack, set(kinds), needed_event_ids(copy["path"]) if copy else None,
                              on_baseline))
        summary = generation(rows, attack)
        report["sets"][label] = {"kind": group["kind"], **summary}
        rows_out += [{"set": label, "kind": group["kind"], **row} for row in rows]
        print(f"\n{group['kind']} {label}: {summary['rules']} rules, ran {summary['ran']}, not testable "
              f"{summary['not_testable']}; caught: {summary['caught']}; counted events matched "
              f"{summary['counted_matched']} of {summary['counted']}; matched at the entry (medium or higher on "
              f"the entry process's own events): {summary['matched_at_entry']} {summary['entry_matched']}; rules "
              f"matching the baseline {summary['rules_matching_baseline']}; rules matching the entry process's own "
              f"events (any level) {summary['rules_on_entry_events']}")
        for row in rows:
            print(_show(row))

    generations = [s for s in report["sets"].values() if s["kind"] == "generation"]
    report["generations"] = across(generations)
    if generations:
        g = report["generations"]
        print(f"\nover the generations: caught in {g['caught_in']} of {g['generations']}; in most: "
              f"{g['caught_in_most']}. Apart, matched at the entry in {g['matched_at_entry_in']} of "
              f"{g['generations']}; in most: {g['matched_at_entry_in_most']}")

    if args.pack:
        run = run_pack(hdir, args.binary, evtx, work / "pack.jsonl")
        pack = {"status": run["status"], "load": run["load"], "reason": run["reason"]}
        if run["status"] == "ran":
            scored = sorted((score_with_entry(rule_id, rule, attack) for rule_id, rule in run["rules"].items()),
                            key=lambda r: (LEVELS.index(r["level"]) if r["level"] in LEVELS else len(LEVELS),
                                           -len(r["on_attack"]), str(r["title"])))
            on_baseline = (run_pack(hdir, args.binary, baseline, work / "pack-baseline.jsonl") if baseline else None)
            base_rules = (on_baseline or {}).get("rules") if on_baseline and on_baseline["status"] == "ran" else None
            catching = [r for r in scored if r["level"] in CAUGHT_LEVELS and r["on_attack"]]
            at_entry_rows = [r for r in scored if r["level"] in CAUGHT_LEVELS and r["on_entry"]]
            for row in catching + at_entry_rows:
                row["baseline_matched"] = (base_rules.get(row["rule_id"], {"count": 0})["count"]
                                           if base_rules is not None else None)
            keys = ("title", "level", "on_attack", "on_entry", "other_events", "baseline_matched")
            pack.update(rules_matched=len(scored), caught=caught(scored),
                        counted_matched=sorted({i for r in catching for i in r["on_attack"]}),
                        catching_rules=[{k: r[k] for k in keys} for r in catching],
                        matched_at_entry=at_entry(scored),
                        entry_matched=sorted({i for r in at_entry_rows for i in r["on_entry"]}),
                        entry_rules=[{k: r[k] for k in keys} for r in at_entry_rows])
            rows_out += [{"set": "pack", "kind": "pack", **row} for row in scored]
            print(f"\nHayabusa's own pack: loaded {run['load']['total_rules']}, after the channel filter "
                  f"{run['load']['enabled_after_channel_filter']}; rules that matched something {len(scored)}; "
                  f"caught: {pack['caught']}; counted events matched {pack['counted_matched']}; matched at the "
                  f"entry: {pack['matched_at_entry']} {pack['entry_matched']}")
            for row in catching:
                print(f"    {row['level']:9} attack {row['on_attack']} other {row['other_events']} baseline "
                      f"{row['baseline_matched']} | {str(row['title'])[:70]}")
            for row in at_entry_rows:
                print(f"    {row['level']:9} entry {row['on_entry']} other {row['other_events']} baseline "
                      f"{row['baseline_matched']} | {str(row['title'])[:70]} (matched at the entry)")
        else:
            print(f"\nHayabusa's own pack: {run['status']} ({run['reason']})")
        report["pack"] = pack

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(json.dumps(report) + "\n")
        for row in rows_out:
            f.write(json.dumps(row) + "\n")
    print(f"\nrows: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
