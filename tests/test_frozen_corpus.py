"""The corpus is frozen (plan in the log, 2026-11-10, Change 61 point 4): which cases pass the 2,000-character
threshold is the selection made with the page reader of 2026-11-10, so a change of the reader cannot move a case in
or out of a set, nor the seed-0 sample. Offline."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from eval.run_eval import FROZEN_CORPUS, load_cases

GOLD = "title: Gold\nlogsource:\n    category: process_creation\ndetection:\n    selection:\n        Image: x\n    condition: selection\n"


def _repo(tmp_path, pages: dict) -> tuple:
    """A manifest with one case per page; a page's text is the given length of prose."""
    (tmp_path / "gold.yml").write_text(GOLD)
    lines = []
    for rule_id, chars in pages.items():
        page = tmp_path / f"{rule_id}.html"
        page.write_text(f"<html><body><p>{'a' * chars}</p></body></html>")
        lines.append(json.dumps({"rule_id": rule_id, "rule_path": "gold.yml", "title": rule_id, "status": "ok",
                                 "logsource": {"category": "process_creation"},
                                 "snapshots": [{"url": f"https://example.com/{rule_id}", "path": page.name}]}))
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text("\n".join(lines) + "\n")
    return manifest, tmp_path


def _ids(cases):
    return [c["rule_id"] for c in cases]


def test_without_a_freeze_the_threshold_decides_as_before(tmp_path):
    manifest, root = _repo(tmp_path, {"long": 3000, "short": 500})
    assert _ids(load_cases(manifest, root, 2000, frozen=None)) == ["long"]


def test_a_frozen_case_is_kept_even_if_its_text_is_now_shorter(tmp_path):
    manifest, root = _repo(tmp_path, {"long": 3000, "short": 500})
    frozen = {"min_chars": 2000, "considered": ["long", "short"], "selected": ["long", "short"]}
    assert _ids(load_cases(manifest, root, 2000, frozen=frozen)) == ["long", "short"]


def test_a_case_the_freeze_left_out_stays_out_even_if_its_text_is_now_longer(tmp_path):
    manifest, root = _repo(tmp_path, {"long": 3000, "short": 500})
    frozen = {"min_chars": 2000, "considered": ["long", "short"], "selected": ["short"]}
    assert _ids(load_cases(manifest, root, 2000, frozen=frozen)) == ["short"]


def test_a_case_the_freeze_never_saw_is_judged_by_its_length(tmp_path):
    manifest, root = _repo(tmp_path, {"long": 3000, "new_long": 2500, "new_short": 100})
    frozen = {"min_chars": 2000, "considered": ["long"], "selected": ["long"]}
    assert _ids(load_cases(manifest, root, 2000, frozen=frozen)) == ["long", "new_long"]


def test_another_threshold_ignores_the_freeze(tmp_path):
    manifest, root = _repo(tmp_path, {"long": 3000, "short": 500})
    frozen = {"min_chars": 2000, "considered": ["long", "short"], "selected": ["long", "short"]}
    assert _ids(load_cases(manifest, root, 400, frozen=frozen)) == ["long", "short"]
    assert _ids(load_cases(manifest, root, 2500, frozen=frozen)) == ["long"]


def test_the_rows_still_record_the_length_the_current_reader_gives(tmp_path):
    manifest, root = _repo(tmp_path, {"short": 500})
    frozen = {"min_chars": 2000, "considered": ["short"], "selected": ["short"]}
    assert load_cases(manifest, root, 2000, frozen=frozen)[0]["text_chars"] == 500


REPO = Path(__file__).resolve().parent.parent


# Change 61's reader (merged 2026-11-11) judges one case differently from the reader the corpus was frozen with,
# the one the log named before the merge (2026-11-10): its text falls under 2,000 characters; the freeze keeps it.
CROSSES_WITH_CHANGE_61 = {"6d5b8176-d87d-4402-8af4-53aee9db7b5d"}


@pytest.mark.skipif(not (REPO / "eval" / "snapshots").is_dir(), reason="the saved pages are local only")
def test_the_committed_freeze_holds_every_case_of_the_manifests_and_keeps_the_selection():
    """One pass over the manifests: the freeze judged every case they have; today's reader differs from its
    verdicts only in the case named before the merge; with the freeze, the selection is the frozen one."""
    frozen = json.loads(FROZEN_CORPUS.read_text())
    judged, passing = set(), set()
    for manifest in sorted((REPO / "eval").glob("manifest*.jsonl")):
        for case in load_cases(manifest, REPO, 0, frozen=None):
            judged.add(case["rule_id"])
            if case["text_chars"] >= frozen["min_chars"]:
                passing.add(case["rule_id"])
    assert judged == set(frozen["considered"])
    assert passing ^ set(frozen["selected"]) == CROSSES_WITH_CHANGE_61
    selected = {c["rule_id"] for manifest in sorted((REPO / "eval").glob("manifest*.jsonl"))
                for c in load_cases(manifest, REPO, frozen["min_chars"])}
    assert selected == set(frozen["selected"])
