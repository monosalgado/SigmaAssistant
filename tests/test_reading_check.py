"""eval/reading_check.py: Change 56's step 1, the user's check of the image readings (plan 2026-11-09, confirmed
2026-11-12): 20 readings marked technical and 10 skipped, drawn at random (seed 0) from the tuning cases' readings;
the user compares each with its image; pass if no reading holds an invented string, at least 16 of the 20 have every
detection-relevant string right (spacing ignored), and at most 1 of the 10 skipped shows such text. Offline."""

from __future__ import annotations

from eval.reading_check import draw, pools, score_sheet, sheet


def _reading(url, status="read", technical=True, text="whoami /priv"):
    return {"url": url, "status": status, "technical": technical, "transcription": text if technical else ""}


MANIFEST = {f"u{n}": {"url": f"u{n}", "file": f"eval/image_snapshots/{n}.png", "cases": ["tuning-1" if n < 50 else "other"],
                      "pages": ["https://r.example/report"], "caption": f"Figure {n}", "alt": ""} for n in range(60)}


def test_the_pools_hold_only_read_images_of_tuning_cases_split_technical_and_skipped():
    readings = [_reading("u1"), _reading("u2", technical=False), _reading("u3", status="cut", technical=None),
                _reading("u55"), _reading("u4", technical=True, text="   ")]
    tech, skipped = pools(readings, MANIFEST, {"tuning-1"})
    assert [r["url"] for r in tech] == ["u1"] and [r["url"] for r in skipped] == ["u2"]


def test_a_sheet_drawn_again_from_the_saved_sample_has_the_same_items():
    from eval.reading_check import draw
    readings = [_reading(f"u{n}", technical=n % 3 != 0) for n in range(50)]
    saved = draw(readings, MANIFEST, {"tuning-1"})
    assert sheet(saved, readings, MANIFEST, {}) == sheet(draw(readings, MANIFEST, {"tuning-1"}), readings, MANIFEST, {})


def test_the_draw_is_fixed_by_the_seed_and_capped_by_the_pool():
    readings = [_reading(f"u{n}", technical=n % 3 != 0) for n in range(50)]
    first = draw(readings, MANIFEST, {"tuning-1"})
    assert first == draw(list(reversed(readings)), MANIFEST, {"tuning-1"})
    assert len(first["technical"]) == 20 and len(first["skipped"]) == 10
    assert not set(first["technical"]) & set(first["skipped"])
    small = draw(readings[:6], MANIFEST, {"tuning-1"})
    assert len(small["technical"]) == 4 and len(small["skipped"]) == 2


def test_the_sheet_links_each_image_and_asks_the_plans_questions():
    readings = [_reading("u1", text="cmd.exe /c whoami"), _reading("u2", technical=False)]
    text = sheet({"technical": ["u1"], "skipped": ["u2"]}, readings, MANIFEST, {"tuning-1": "A report"},
                 image_prefix="../")
    assert "[eval/image_snapshots/1.png](../eval/image_snapshots/1.png)" in text and "cmd.exe /c whoami" in text
    assert "![T1](../eval/image_snapshots/1.png)" in text and "![S1](../eval/image_snapshots/2.png)" in text
    assert "- Invented string (yes/no):" in text and "- Every detection string right (yes/no):" in text
    assert "- Shows detection text (yes/no):" in text and "A report" in text


def test_the_filled_sheet_is_scored_by_the_plans_rule():
    def item(kind, n, **answers):
        lines = [f"### {kind}{n}"]
        lines += [f"- {q} (yes/no): {a}" for q, a in answers.items()]
        return "\n".join(lines)
    good = [item("T", n, **{"Invented string": "no", "Every detection string right": "yes"}) for n in range(1, 21)]
    skipped = [item("S", n, **{"Shows detection text": "no"}) for n in range(1, 11)]
    assert score_sheet("\n".join(good + skipped)) == {"answered": 30, "unanswered": 0, "invented": 0,
                                                      "all_right": 20, "skipped_with_text": 0, "passes": True}
    some = good[:]
    some[0] = item("T", 1, **{"Invented string": "yes", "Every detection string right": "no"})
    out = score_sheet("\n".join(some + skipped))
    assert out["invented"] == 1 and out["passes"] is False
    worse = [item("T", n, **{"Invented string": "no", "Every detection string right": "yes" if n > 5 else "no"})
             for n in range(1, 21)]
    assert score_sheet("\n".join(worse + skipped))["passes"] is False                     # 15 of 20 right
    two = [item("S", n, **{"Shows detection text": "yes" if n <= 2 else "no"}) for n in range(1, 11)]
    assert score_sheet("\n".join(good + two))["passes"] is False                          # 2 of 10 skipped show text


def test_an_unanswered_sheet_does_not_pass():
    blank = "### T1\n- Invented string (yes/no): \n- Every detection string right (yes/no): \n"
    out = score_sheet(blank)
    assert out["unanswered"] == 1 and out["passes"] is False
