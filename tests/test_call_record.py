"""Tests for the record of every model call, word for word (the user, 2026-11-24: "I want to see exactly each output
of each pipeline to understand the thinking of the LLM, so we can include it also in the slides").

Off unless SIGMA_CALL_RECORD names a file. Then each call to the local model appends one JSON line: when, the step,
the model, the messages sent and the answer as it came back (and the model's thinking, if it gave any). Telemetry
keeps only counts. The answer the pipeline gets is the same with the record on or off, and a record that cannot be
written never stops a call. Offline: a stand-in OpenAI client and counter, as in test_prompt_ceiling.py.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from backend import llm_client
from backend.call_record import ENV
from backend.llm_client import PROMPT_TOKEN_CEILING, OllamaLLMClient, OutputLimitReached, PromptTooLarge
from backend.telemetry import TELEMETRY, stage_scope

ANSWER = '{"attack_flow": "message -> class built -> XML fetched -> process started"}'


class _Completions:
    def __init__(self, content=ANSWER, finish_reason="stop", fail=None, reasoning=None):
        self.content, self.finish_reason, self.fail, self.reasoning = content, finish_reason, fail, reasoning
        self.sent = []

    def create(self, **kwargs):
        self.sent.append(kwargs)
        if self.fail:
            raise self.fail
        message = SimpleNamespace(content=self.content)
        if self.reasoning:
            message.reasoning = self.reasoning
        choice = SimpleNamespace(message=message, finish_reason=self.finish_reason)
        return SimpleNamespace(choices=[choice], usage=None)


def _client(**kw):
    client = OllamaLLMClient.__new__(OllamaLLMClient)
    client.model_name = "fake-model"
    client._completions = _Completions(**kw)
    client._openai = SimpleNamespace(chat=SimpleNamespace(completions=client._completions))
    return client


@pytest.fixture(autouse=True)
def one_token_per_char(monkeypatch):
    monkeypatch.setattr(llm_client, "count_tokens", len)
    monkeypatch.delenv(ENV, raising=False)
    TELEMETRY.reset()


def _lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_off_by_default_nothing_is_written(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert _client().generate("prompt") == ANSWER
    assert list(tmp_path.iterdir()) == []


def test_on_each_call_is_written_word_for_word_with_its_step(tmp_path, monkeypatch):
    out = tmp_path / "calls.jsonl"
    monkeypatch.setenv(ENV, str(out))
    client = _client()
    with stage_scope("poc_analysis"):
        answer = client.generate("read this code", temperature=0.0)
    assert answer == ANSWER
    [line] = _lines(out)
    assert line["stage"] == "poc_analysis"
    assert line["model"] == "fake-model"
    assert line["answer"] == ANSWER
    assert line["messages"] == client._completions.sent[0]["messages"]
    assert line["messages"][-1] == {"role": "user", "content": "read this code"}
    assert line["ok"] is True and line["output_limited"] is False and line["refused"] is False
    assert line["temperature"] == 0.0 and line["json_mode"] is True
    assert line["at"] and line["latency_s"] >= 0


def test_calls_are_appended_in_order(tmp_path, monkeypatch):
    out = tmp_path / "calls.jsonl"
    monkeypatch.setenv(ENV, str(out))
    client = _client()
    for stage in ("attack_vector", "analysis", "generation"):
        with stage_scope(stage):
            client.generate(f"step {stage}")
    assert [line["stage"] for line in _lines(out)] == ["attack_vector", "analysis", "generation"]


def test_a_model_that_thinks_has_its_thinking_written_too(tmp_path, monkeypatch):
    out = tmp_path / "calls.jsonl"
    monkeypatch.setenv(ENV, str(out))
    _client(reasoning="first I look at the class name").generate("p")
    assert _lines(out)[0]["reasoning"] == "first I look at the class name"


def test_a_failed_call_is_written_with_its_error_and_still_raised(tmp_path, monkeypatch):
    out = tmp_path / "calls.jsonl"
    monkeypatch.setenv(ENV, str(out))
    with pytest.raises(TimeoutError):
        _client(fail=TimeoutError("spark timed out")).generate("p")
    [line] = _lines(out)
    assert line["ok"] is False and "spark timed out" in line["error"] and line["answer"] is None


def test_a_refused_prompt_is_written_as_refused(tmp_path, monkeypatch):
    out = tmp_path / "calls.jsonl"
    monkeypatch.setenv(ENV, str(out))
    with pytest.raises(PromptTooLarge):
        _client().generate("x" * (PROMPT_TOKEN_CEILING + 1))
    [line] = _lines(out)
    assert line["refused"] is True and line["ok"] is False and line["answer"] is None


def test_an_answer_cut_at_the_output_limit_is_written_as_cut(tmp_path, monkeypatch):
    out = tmp_path / "calls.jsonl"
    monkeypatch.setenv(ENV, str(out))
    with pytest.raises(OutputLimitReached):
        _client(finish_reason="length").generate("p", temperature=0.0)
    [line] = _lines(out)
    assert line["output_limited"] is True and line["answer"] == ANSWER


def test_a_record_that_cannot_be_written_does_not_stop_the_call(tmp_path, monkeypatch):
    blocker = tmp_path / "a-file"
    blocker.write_text("not a folder")
    monkeypatch.setenv(ENV, str(blocker / "calls.jsonl"))
    assert _client().generate("p") == ANSWER


def test_a_new_folder_for_the_record_is_made(tmp_path, monkeypatch):
    out = tmp_path / "runs" / "calls.jsonl"
    monkeypatch.setenv(ENV, str(out))
    _client().generate("p")
    assert len(_lines(out)) == 1
