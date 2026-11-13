"""Tests for running an older version of the pipeline (the May code, 2ec05f6) through today's
harness (user, 2026-09-28: "rerun the may code on the same saved pages, several times each").

The old code cannot be imported next to today's `backend` package, so it runs in a worker
process (`eval/old_code_worker.py`) and the harness talks to it one case at a time
(`eval/old_code.py`). Everything the harness does around the pipeline stays today's code: the
saved pages, the row, the scorer, resuming, and stopping at a failed call.

Offline: a stand-in transport replaces the worker process; no LLM, no network.
"""

from __future__ import annotations

import io
import json

from backend.telemetry import TELEMETRY, stage_scope
from eval import old_code_worker
from eval.old_code import OldCodeAgent, replay_calls
from eval.run_eval import _PocSnapshotRequests, _SnapshotRequests, run_case

RULE = """title: Sudo negative user id
id: 11111111-2222-3333-4444-555555555555
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        CommandLine|contains: '-u#-1'
    condition: selection
"""

GOLD = {"title": "Gold", "logsource": {"category": "process_creation", "product": "linux"},
        "detection": {"selection": {"CommandLine|contains": "-u#-1"}, "condition": "selection"}}


def _call(stage="generation", ok=True):
    return {"backend": "ollama", "tier": "economy", "model": "qwen3-coder:30b", "operation": "generate",
            "latency_s": 2.0, "prompt_chars": 100, "response_chars": 50, "prompt_tokens": 30,
            "completion_tokens": 20, "thinking_tokens": None, "total_tokens": 50, "ok": ok,
            "error": None if ok else "APITimeoutError: Request timed out", "stage": stage,
            "output_limited": False}


class _Transport:
    """Stands in for the worker process: records requests, returns canned replies."""

    def __init__(self, replies):
        self.replies, self.requests = list(replies), []

    def ask(self, request):
        self.requests.append(request)
        return self.replies.pop(0)


def _reply(**over):
    reply = {"ok": True, "result": {"rule": "```yaml\n" + RULE + "```", "pipeline_metadata": {
        "attack_vector": {"primary_telemetry": "process_creation"}}},
        "calls": [_call("attack_vector"), _call("generation")],
        "served": 1, "missed": 0, "poc_served": 0, "poc_missed": 0}
    reply.update(over)
    return reply


def _case():
    return {"rule_id": "r-1", "rule_path": "x.yml", "title": "t", "category": "process_creation",
            "product": "linux", "urls": ["https://example.com/a"],
            "url_to_path": {"https://example.com/a": "/snap/a.html"}, "text_chars": 5000, "gold": GOLD}


# --- the harness side -------------------------------------------------------------------

def test_the_workers_calls_are_recorded_with_their_stage():
    TELEMETRY.reset()
    replay_calls([_call("analysis"), _call("generation", ok=False)])
    calls = TELEMETRY.as_dicts()
    assert [c["stage"] for c in calls] == ["analysis", "generation"]
    assert calls[1]["ok"] is False and calls[1]["total_tokens"] == 50


def test_a_request_refused_at_the_token_ceiling_stays_refused_not_failed():
    # Found in the Change 55 live check (2026-11-09): the worker sent `refused`, the replay dropped it, so a prompt
    # over the 30,000-token ceiling (Change 49) stopped a `--code` run as a failed call; run directly it is a finding.
    TELEMETRY.reset()
    refused = {**_call("analysis", ok=False), "refused": True, "error": "prompt of 30131 tokens is over the ceiling"}
    limited = {**_call("generation"), "output_limited": True, "cut_tail": "...", "thinking_allowed": False}
    replay_calls([refused, limited])
    calls = TELEMETRY.as_dicts()
    assert calls[0]["refused"] is True and calls[0]["ok"] is False
    assert calls[1]["output_limited"] is True and calls[1]["cut_tail"] == "..." and calls[1]["thinking_allowed"] is False


def test_a_case_runs_through_todays_harness_and_is_scored_by_todays_scorer():
    transport = _Transport([_reply()])
    agent = OldCodeAgent(transport=transport, model_name="qwen3-coder:30b")
    row = run_case(agent, _case(), {"arm": "may"}, no_web_enrich=True,
                   poc_url_map={"https://raw.example/x.py": {"path": None, "status": 404}})
    request = transport.requests[0]
    assert request["description"] == "https://example.com/a"
    assert request["url_to_path"] == {"https://example.com/a": "/snap/a.html"}      # the saved pages
    assert request["poc_url_map"] == {"https://raw.example/x.py": {"path": None, "status": 404}}
    assert row["error"] is None and row["n_rules"] == 1
    assert row["scores"]["logsource"]["exact_match"] is True
    assert row["pipeline"]["attack_vector"]["primary_telemetry"] == "process_creation"
    assert row["snapshots_served"] == 1 and row["snapshots_missed"] == 0
    assert [c["stage"] for c in row["llm_calls"]] == ["attack_vector", "generation"]


def test_a_failed_call_in_the_old_code_stops_the_run_like_any_other():
    from eval.run_eval import unmeasured_reason
    agent = OldCodeAgent(transport=_Transport([_reply(calls=[_call("analysis", ok=False)])]),
                         model_name="m")
    row = run_case(agent, _case(), {"arm": "may"}, no_web_enrich=True)
    assert "1 of 1 LLM calls failed" in unmeasured_reason(row)


def test_a_crash_in_the_old_code_is_an_error_row_with_its_traceback():
    agent = OldCodeAgent(transport=_Transport([_reply(ok=False, result=None, error="KeyError: 'rules'",
                                                      traceback="Traceback ... KeyError")]), model_name="m")
    row = run_case(agent, _case(), {"arm": "may"}, no_web_enrich=True)
    assert row["error"] == "OldCodeError: KeyError: 'rules'"
    assert "KeyError" in row["traceback"]
    assert row["scores"] is None


def test_a_worker_that_died_counts_as_a_failed_call_so_the_case_is_not_written():
    from eval.run_eval import unmeasured_reason
    agent = OldCodeAgent(transport=_Transport([None]), model_name="m")
    row = run_case(agent, _case(), {"arm": "may"}, no_web_enrich=True)
    assert "worker" in unmeasured_reason(row)


# --- the worker side --------------------------------------------------------------------

def test_the_workers_page_snapshots_behave_like_the_harness_own():
    pages = {"https://example.com/a": __file__}
    ours, theirs = old_code_worker.SnapshotRequests(pages), _SnapshotRequests(pages)
    for url in ("https://example.com/a#frag", "https://example.com/missing"):
        a, b = ours.get(url, timeout=10), theirs.get(url, timeout=10)
        assert (a.status_code, a.content) == (b.status_code, b.content)
    assert (ours.served, ours.missed) == (theirs.served, theirs.missed) == (1, 1)
    poc = {"https://raw.example/x.py": {"path": __file__, "status": 200},
           "https://raw.example/gone.py": {"path": None, "status": 404}}
    ours, theirs = old_code_worker.PocSnapshotRequests(poc), _PocSnapshotRequests(poc)
    for url in poc.keys() | {"https://raw.example/other.py"}:
        a, b = ours.get(url), theirs.get(url)
        assert (a.status_code, a.text) == (b.status_code, b.text)
    assert (ours.served, ours.missed) == (theirs.served, theirs.missed) == (2, 1)


class _Module:
    requests = "the real requests module"


class _OldOrchestrator:
    """Stands in for the May orchestrator: its stage modules fetch through `requests`."""

    def __init__(self, preprocess, poc, fail=None):
        self.preprocess, self.poc, self.fail = preprocess, poc, fail

    def run_sync(self, description):
        page = self.preprocess.requests.get("https://example.com/a")
        self.poc.requests.get("https://raw.example/x.py")
        with stage_scope("generation"):
            TELEMETRY.record(backend="ollama", tier="economy", model="m", operation="generate",
                             latency_s=1.0, prompt_chars=len(page.content))
        if self.fail:
            raise self.fail
        return {"rule": "rules for " + description, "pipeline_metadata": {"x": 1},
                "context": {"sigma": ["large"]}}


def test_the_worker_serves_the_saved_pages_and_returns_the_result_and_its_calls():
    pre, poc = _Module(), _Module()
    request = {"description": "https://example.com/a", "url_to_path": {"https://example.com/a": __file__},
               "poc_url_map": {}}
    reply = old_code_worker.handle(request, _OldOrchestrator(pre, poc), pre, poc)
    assert reply["ok"] is True
    assert reply["result"] == {"rule": "rules for https://example.com/a", "pipeline_metadata": {"x": 1}}
    assert (reply["served"], reply["missed"], reply["poc_served"], reply["poc_missed"]) == (1, 0, 0, 1)
    assert [c["stage"] for c in reply["calls"]] == ["generation"]
    assert pre.requests == poc.requests == "the real requests module"      # restored afterwards


def test_the_worker_reports_a_crash_with_the_calls_made_before_it():
    pre, poc = _Module(), _Module()
    reply = old_code_worker.handle({"description": "d", "url_to_path": {}, "poc_url_map": {}},
                                   _OldOrchestrator(pre, poc, fail=KeyError("rules")), pre, poc)
    assert reply["ok"] is False and reply["error"] == "KeyError: 'rules'"
    assert "KeyError" in reply["traceback"] and len(reply["calls"]) == 1


def test_the_worker_answers_one_json_line_per_request():
    requests = io.StringIO(json.dumps({"n": 1}) + "\n" + json.dumps({"n": 2}) + "\n")
    replies = io.StringIO()
    old_code_worker.serve(requests, replies, lambda request: {"echo": request["n"]})
    assert [json.loads(l) for l in replies.getvalue().splitlines()] == [{"echo": 1}, {"echo": 2}]


# --- the harness option -----------------------------------------------------------------

def test_every_row_records_which_code_ran():
    from argparse import Namespace
    from eval.run_eval import run_config
    args = Namespace(arm="may_heldout_r1", no_web_enrich=True, min_chars=2000, code="../SigmaAssistant-may")
    agent = OldCodeAgent(transport=_Transport([]), model_name="qwen3-coder:30b")
    agent.code_revision = "2ec05f6"
    config = run_config(agent, args)
    assert config["code"] == "2ec05f6" and config["code_path"] == "../SigmaAssistant-may"
    assert config["arm"] == "may_heldout_r1" and config["web_enrich"] is False
    assert config["primary_model"] == "qwen3-coder:30b"


def test_todays_code_records_its_own_commit():
    from argparse import Namespace
    from eval.run_eval import run_config
    args = Namespace(arm="main_heldout_r1", no_web_enrich=True, min_chars=2000, code=None)
    agent = type("A", (), {"client": type("C", (), {"model_name": "qwen3-coder:30b"})()})()
    config = run_config(agent, args, head_revision=lambda: "abc1234")
    assert config["code"] == "abc1234" and config["code_path"] is None


# --- Change 56: the saved image readings reach the worker -------------------------------
# Both versions of a session run as `--code` checkouts (the session script), so B's readings have to reach B's worker.
# The worker installs them on the code's own page reader; a reading the file lacks stops the run; a run asked to
# replay readings starts only if the code says it replays that file.

class _ImagesModule:
    """Stands in for Change 56's `backend.pipeline.images` in the code under test."""

    class MissingImageReading(Exception):
        pass

    class ReplayImageReader:
        def __init__(self, path):
            self.path, self.readings = path, {"https://x/1.png": {}, "https://x/2.png": {}}


class _PageReader:
    image_reader = "the live reader the app's settings gave"


def _with_stage(stage):
    orchestrator = type("O", (), {})()
    orchestrator.preprocess = stage
    return orchestrator


def test_the_worker_is_started_with_the_saved_readings_only_when_asked(tmp_path):
    from eval.old_code import worker_command
    plain = worker_command("../c56", True)
    assert "--image-readings" not in plain and plain[-3:] == ["--code", "../c56", "--no-web-enrich"]
    asked = worker_command("../c56", True, tmp_path / "r.jsonl")
    assert asked[asked.index("--image-readings") + 1] == str((tmp_path / "r.jsonl").resolve())


def test_the_worker_installs_the_saved_readings_on_the_codes_page_reader(tmp_path):
    orchestrator = _with_stage(_PageReader())
    stops, said = old_code_worker.install_image_readings(orchestrator, tmp_path / "r.jsonl", lambda: _ImagesModule)
    assert isinstance(orchestrator.preprocess.image_reader, _ImagesModule.ReplayImageReader)
    assert stops == (_ImagesModule.MissingImageReading,)
    assert said == {"image_readings": str((tmp_path / "r.jsonl").resolve()), "image_readings_count": 2}


def test_without_saved_readings_the_worker_reads_no_image_not_even_live():
    orchestrator = _with_stage(_PageReader())
    assert old_code_worker.install_image_readings(orchestrator, None, lambda: _ImagesModule) == (
        (), {"image_readings": None})
    assert orchestrator.preprocess.image_reader is None
    older = _with_stage(object())                                    # code older than Change 56: nothing to set
    assert old_code_worker.install_image_readings(older, None, lambda: _ImagesModule) == ((), {"image_readings": None})


def test_saved_readings_for_code_that_cannot_read_images_stop_the_worker_at_start(tmp_path):
    import pytest
    with pytest.raises(SystemExit, match="cannot read images"):
        old_code_worker.install_image_readings(_with_stage(object()), tmp_path / "r.jsonl", lambda: _ImagesModule)


def test_the_worker_reports_a_reading_the_file_lacks_as_such():
    pre, poc = _Module(), _Module()
    request = {"description": "d", "url_to_path": {}, "poc_url_map": {}}
    missing = _ImagesModule.MissingImageReading("https://x/3.png")
    reply = old_code_worker.handle(request, _OldOrchestrator(pre, poc, fail=missing), pre, poc,
                                   missing_reading=(_ImagesModule.MissingImageReading,))
    assert reply["ok"] is False and reply["missing_image_reading"] is True and "https://x/3.png" in reply["error"]
    other = old_code_worker.handle(request, _OldOrchestrator(pre, poc, fail=KeyError("rules")), pre, poc,
                                   missing_reading=(_ImagesModule.MissingImageReading,))
    assert other["ok"] is False and "missing_image_reading" not in other          # any other crash: an error row


def test_a_missing_reading_stops_the_run_instead_of_writing_a_row():
    import pytest
    from eval.old_code import MissingImageReading
    agent = OldCodeAgent(transport=_Transport([_reply(ok=False, result=None, missing_image_reading=True,
                                                      error="MissingImageReading: https://x/3.png")]), model_name="m")
    with pytest.raises(MissingImageReading, match="https://x/3.png"):
        run_case(agent, _case(), {"arm": "B"}, no_web_enrich=True)


def test_the_row_keeps_the_codes_image_record():
    record = {"pages": [{"url": "https://example.com/a", "found": 2, "read": 2, "technical": 1, "placed": 1}],
              "images": [], "chars_added": 120, "reached_poc": []}
    reply = _reply()
    reply["result"]["pipeline_metadata"]["image_reading"] = record
    row = run_case(OldCodeAgent(transport=_Transport([reply]), model_name="m"), _case(), {"arm": "B"},
                   no_web_enrich=True)
    assert row["pipeline"]["image_reading"] == record


def test_a_run_asked_to_replay_readings_starts_only_if_the_code_says_it_replays_that_file(tmp_path):
    import hashlib
    from argparse import Namespace

    import pytest
    from eval.run_eval import check_image_readings, run_config
    readings, other = tmp_path / "r.jsonl", tmp_path / "other.jsonl"
    readings.write_text('{"url": "https://x/1.png"}\n')
    transport = _Transport([])
    transport.hello = {"image_readings": str(readings.resolve()), "image_readings_count": 1}
    agent = OldCodeAgent(transport=transport, model_name="m")
    check_image_readings(agent, readings)                                          # confirmed: starts
    check_image_readings(OldCodeAgent(transport=_Transport([]), model_name="m"), None)   # none asked, none read
    with pytest.raises(SystemExit):
        check_image_readings(agent, other)                                         # a different file
    with pytest.raises(SystemExit):
        check_image_readings(OldCodeAgent(transport=_Transport([]), model_name="m"), readings)   # not confirmed
    direct = type("A", (), {"client": type("C", (), {"model_name": "m"})()})()
    with pytest.raises(SystemExit, match="--code"):
        check_image_readings(direct, readings)                     # this checkout's own pipeline reads no image
    args = Namespace(arm="B", no_web_enrich=True, min_chars=2000, code="../c56", image_readings=str(readings))
    config = run_config(agent, args)
    assert config["image_readings"] == {"path": str(readings),
                                        "sha256": hashlib.sha256(readings.read_bytes()).hexdigest()}
