"""Change 61 (plan in the log, 2026-11-10, and its addition): the page reader reads the page in its order, each text
once, with the page's own spaces; code past the cut is kept at the end. Offline: small HTML pages; no network."""

from __future__ import annotations

from backend.pipeline.stage_preprocess import CODE_FURTHER_DOWN, PreprocessStage
from backend.pipeline.stage_poc_analysis import PoCAnalysisStage


def _read(body: str, limit: int = None) -> str:
    stage = PreprocessStage(None, "")
    if limit:
        stage.MAX_PAGE_TEXT = limit
    html = f"<html><head><title>T</title></head><body>{body}</body></html>".encode()
    text, title = stage._extract_page_content(html, "https://example.com/report")
    assert title == "T"
    return text


CMD = "powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"


# --- in order ------------------------------------------------------------------------------------------------------

def test_a_code_block_stays_between_the_sentences_around_it():
    text = _read(f"<article><p>The loader then starts PowerShell:</p><pre>{CMD}</pre>"
                 "<p>The script downloads the second stage.</p></article>")
    first, code, last = text.index("The loader then"), text.index(CMD), text.index("The script downloads")
    assert first < code < last
    assert "Code/Config Snippets" not in text and "Article Content" not in text


def test_code_blocks_keep_their_fences_and_the_poc_stage_still_finds_them():
    text = _read(f"<p>The loader then starts PowerShell:</p><pre>{CMD}</pre>")
    assert f"```\n{CMD}\n```" in text or f"```powershell\n{CMD}\n```" in text
    snippets = PoCAnalysisStage(None, "")._extract_code_blocks(text)
    assert [s["content"] for s in snippets] == [CMD]


def test_a_code_block_inside_a_list_item_splits_it_in_place():
    text = _read(f"<ul><li>Step two runs the payload:<pre>{CMD}</pre>and deletes itself afterwards.</li></ul>")
    assert text.index("Step two runs") < text.index(CMD) < text.index("and deletes itself")


def test_a_long_multiline_inline_code_element_is_a_block_and_a_short_one_stays_in_the_sentence():
    long_code = "rundll32.exe C:\\Users\\Public\\a.dll,Start\nreg add HKCU\\Software\\X /v Y /d Z /f"
    text = _read(f"<p>It ran <code>whoami</code> first.</p><div><code>{long_code}</code></div>")
    assert "It ran whoami first." in text
    assert f"\n{long_code}\n```" in text


def test_short_pre_blocks_are_not_code_blocks():
    assert "```" not in _read("<p>A short example follows here.</p><pre>ls -la</pre>")


# --- each text once ------------------------------------------------------------------------------------------------

def test_a_paragraph_inside_a_list_item_is_read_once():
    text = _read("<ul><li><p>The actor used a renamed copy of AdFind.</p></li></ul>")
    assert text.count("renamed copy of AdFind") == 1


def test_nested_blockquotes_and_table_cells_are_read_once():
    text = _read("<blockquote><p>Quoted analysis of the dropper behaviour.</p></blockquote>"
                 "<table><tr><td><p>Cell text about the registry key.</p></td></tr></table>")
    assert text.count("Quoted analysis") == 1 and text.count("Cell text about") == 1


def test_the_page_order_of_prose_is_kept():
    text = _read("<h2>Initial access</h2><p>A phishing mail carried the archive.</p>"
                 "<h2>Execution</h2><p>The archive held a shortcut file.</p>")
    order = [text.index(s) for s in ("Initial access", "A phishing mail", "Execution", "The archive held")]
    assert order == sorted(order)


def test_navigation_and_scripts_are_still_removed():
    text = _read("<nav><p>Home Blog About Contact Careers</p></nav><script>var tracking = 1;</script>"
                 "<p>The article itself starts here.</p><footer><p>Copyright notice and links</p></footer>")
    assert "The article itself" in text
    assert "Home Blog" not in text and "tracking" not in text and "Copyright" not in text


# --- the page's own spaces -------------------------------------------------------------------------------------------

def test_inline_tags_keep_the_spaces_the_page_has():
    text = _read("<p>The attacker ran <code>whoami /priv</code> and then <a href='x'>downloaded</a> "
                 "<b>payload.exe</b> to <i>C:\\Temp</i>.</p>")
    assert "The attacker ran whoami /priv and then downloaded payload.exe to C:\\Temp." in text


def test_no_space_is_added_where_the_page_has_none():
    assert "Example of the technique." in _read("<p><b>Ex</b>ample of the technique.</p>")


def test_runs_of_whitespace_in_prose_become_one_space_and_code_is_left_as_written():
    code = "if (x) {\n    run();\n}\n// a comment line that is long enough"
    text = _read(f"<p>The   sample\n   checks    the locale.</p><pre>{code}</pre>")
    assert "The sample checks the locale." in text
    assert code in text


# --- the cut -------------------------------------------------------------------------------------------------------

def test_a_page_under_the_limit_has_no_moved_code():
    assert CODE_FURTHER_DOWN not in _read(f"<p>Short page about the attack.</p><pre>{CMD}</pre>", limit=5000)


def test_code_that_would_fall_past_the_cut_is_kept_at_the_end_under_a_heading():
    filler = "".join(f"<p>Paragraph {i} of background about the threat actor and its history.</p>" for i in range(80))
    text = _read(f"<p>Introduction to the campaign.</p>{filler}<p>Finally it runs:</p><pre>{CMD}</pre>", limit=3000)
    assert len(text) <= 3000
    assert CMD in text and CODE_FURTHER_DOWN in text
    assert text.index(CODE_FURTHER_DOWN) < text.index(CMD)
    assert text.startswith("Introduction to the campaign.")


def test_code_already_inside_the_cut_is_not_repeated_at_the_end():
    filler = "".join(f"<p>Paragraph {i} of background about the threat actor and its history.</p>" for i in range(80))
    text = _read(f"<p>It starts with:</p><pre>{CMD}</pre>{filler}", limit=3000)
    assert text.count(CMD) == 1 and CODE_FURTHER_DOWN not in text


def test_the_in_order_part_keeps_at_least_half_the_budget():
    filler = "".join(f"<p>Paragraph {i} of background about the threat actor and its history.</p>" for i in range(80))
    blocks = "".join(f"<pre>{CMD} {i} {'x' * 400}</pre>" for i in range(20))
    text = _read(f"<p>Introduction to the campaign.</p>{filler}{blocks}", limit=4000)
    assert len(text) <= 4000
    assert text.index(CODE_FURTHER_DOWN) >= 2000 - 200
