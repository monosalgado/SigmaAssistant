"""Stage 1: Input Preprocessing - URL fetching, text segmentation, image transcription."""

from __future__ import annotations
import re
import requests
from bs4 import BeautifulSoup, NavigableString, Tag
from backend.pipeline.base_stage import PipelineStage
from backend.pipeline import prompts


# Change 61: the heading over code blocks that a long page moves to its end, so that they survive the cut.
CODE_FURTHER_DOWN = "--- Code further down the page (moved here: the page is longer than the reader keeps) ---"
# The elements prose is read from (as before Change 61); an element inside one already read is not read again.
_TEXT_TAGS = frozenset({"h1", "h2", "h3", "h4", "p", "li", "td", "th", "blockquote", "figcaption"})
_CODE_MARK = re.compile("\x00CODE(\\d+)\x00")


class PreprocessStage(PipelineStage):
    name = "preprocessing"
    description = "Parsing input, fetching URLs, and processing images"

    # Generous limit for technical articles (CVE writeups, blog posts).
    # Downstream consumers (poc_analysis, attack_vector, analysis, review) run on
    # Spark/Ollama — no API cost. The only Gemini-primary consumer is stage_generate.
    # 40k chars x up to 3 URLs = ~120k chars (~30k tokens), trivial vs. 1M context.
    MAX_PAGE_TEXT = 40000

    def run(self, context: dict) -> dict:
        query = context["original_query"]
        media_file = context.get("media_file")

        # 1. Extract and fetch URLs
        urls = re.findall(
            r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+',
            query
        )

        url_content = []
        for url in urls[:3]:  # Limit to 3 URLs
            try:
                resp = requests.get(url, timeout=10, headers={
                    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                                  "AppleWebKit/537.36 (KHTML, like Gecko) "
                                  "Chrome/120.0.0.0 Safari/537.36"
                })
                if resp.status_code == 200:
                    page_text, title = self._extract_page_content(resp.content, url)
                    url_content.append({
                        "url": url,
                        "text": page_text,
                        "title": title,
                    })
                    print(f"[{self.name}] Fetched URL: {url} ({len(page_text)} chars)")
                else:
                    print(f"[{self.name}] URL returned {resp.status_code}: {url}")
            except Exception as e:
                print(f"[{self.name}] Failed to fetch {url}: {e}")

        # 2. Text segmentation - combine user query with fetched content
        combined_parts = [query]
        for uc in url_content:
            combined_parts.append(f"\n--- Content from {uc['url']} ---\n{uc['text']}")

        combined_text = "\n".join(combined_parts)

        # Split into segments by double newlines or headers
        segments = [s.strip() for s in re.split(r'\n{2,}|(?=^#{1,3}\s)', combined_text) if s.strip()]
        if not segments:
            segments = [combined_text]

        # 3. Image transcription (if media attached)
        image_transcription = None
        if media_file:
            image_transcription = self._transcribe_image(media_file, query)

        if image_transcription:
            combined_text += f"\n\n--- Image Content ---\n{image_transcription}"
            segments.append(f"Image Content: {image_transcription}")

        # Update context
        context["preprocessed"] = {
            "original_query": query,
            "segments": segments,
            "url_content": url_content,
            "image_transcription": image_transcription,
            "combined_text": combined_text,
        }
        print(f"[{self.name}] Preprocessed: {len(segments)} segments, "
              f"{len(url_content)} URLs, "
              f"combined_text={len(combined_text)} chars, "
              f"image={'yes' if image_transcription else 'no'}")
        return context

    def _extract_page_content(self, html_bytes: bytes, url: str) -> tuple:
        """Extract the page's text in its own order, code blocks fenced where they are (Change 61).

        Returns (page_text, title). Before Change 61 every code block was moved to the top (so that it survived the
        stages' first 8,000 characters, a window gone since Change 12), every element's text was taken with its
        spaces stripped (`get_text(strip=True)` glued "ran <code>whoami</code> and" into "ranwhoamiand"), and a
        paragraph inside a list item was read twice. Now: the page's order; each text once; the page's own spaces,
        runs of whitespace as one; and when the page is longer than MAX_PAGE_TEXT, the code blocks that would fall
        past the cut are kept at the end under CODE_FURTHER_DOWN, the in-order part shortened to make room (to no
        less than half the budget).
        """
        soup = BeautifulSoup(html_bytes, "html.parser")

        title = soup.title.string if soup.title else url
        title = str(title).strip()

        # Remove non-content elements
        for tag in soup.find_all(["nav", "footer", "aside", "script", "style",
                                   "header", "form", "iframe", "noscript"]):
            tag.decompose()

        # Code blocks: the same ones as before (a <pre> of 20+ characters; a multi-line <code> of 50+ outside it),
        # each replaced by a marker where it is, so that the prose around it can be read in order.
        blocks = []

        def mark(tag, code_text):
            blocks.append(f"```{self._guess_code_language(code_text)}\n{code_text.strip()}\n```")
            tag.replace_with(NavigableString(f" \x00CODE{len(blocks) - 1}\x00 "))

        for pre_tag in soup.find_all("pre"):
            if pre_tag.find_parent("pre") is not None:
                continue
            code_text = pre_tag.get_text()
            if len(code_text.strip()) >= 20:
                mark(pre_tag, code_text)
        for code_tag in soup.find_all("code"):
            code_text = code_tag.get_text()
            if len(code_text.strip()) > 50 and "\n" in code_text:
                mark(code_tag, code_text)

        # The page in order: an element prose is read from gives its text once (with the page's own spaces); a
        # code block inside it splits it where the block is; a block outside such elements comes where it is.
        pieces = []

        def emit(text: str) -> None:
            at = 0
            for found in _CODE_MARK.finditer(text):
                piece = " ".join(text[at:found.start()].split())
                if len(piece) > 5:
                    pieces.append(("prose", piece))
                pieces.append(("code", blocks[int(found.group(1))]))
                at = found.end()
            piece = " ".join(text[at:].split())
            if len(piece) > 5:
                pieces.append(("prose", piece))

        stack = [iter(soup.children)]                  # iterative: broken pages nest deeper than Python's recursion
        while stack:
            child = next(stack[-1], None)
            if child is None:
                stack.pop()
                continue
            if isinstance(child, Tag):
                if child.name in _TEXT_TAGS:
                    emit(child.get_text())
                else:
                    stack.append(iter(child.children))
            elif isinstance(child, NavigableString):
                for found in _CODE_MARK.finditer(str(child)):
                    pieces.append(("code", blocks[int(found.group(1))]))

        return self._assemble(pieces), title

    def _assemble(self, pieces: list) -> str:
        """The pieces joined in order; past MAX_PAGE_TEXT, the code that would be cut is kept at the end (Change 61)."""
        parts, spans, position = [], [], 0
        for kind, text in pieces:
            part = text if kind == "prose" else f"\n{text}\n"
            if parts:
                position += 1                            # the line break that joins the parts
            start = position
            parts.append(part)
            position += len(part)
            if kind == "code":
                spans.append((start, position, text))
        full = "\n".join(parts)
        limit = self.MAX_PAGE_TEXT
        if len(full) <= limit:
            return full
        keep = limit
        while True:
            later = [span for span in spans if span[1] > keep]
            reserve = sum(len(text) + 2 for _, _, text in later) + len(CODE_FURTHER_DOWN) + 3
            target = max(limit - reserve, limit // 2)
            if later and later[0][0] < target:
                target = later[0][0]                     # never cut a block in two
            if target >= keep:
                break
            keep = target
        later = [text for _, end, text in spans if end > keep]
        head = full[:keep]
        if "\n" in head:
            head = head[:head.rfind("\n")]                # end at a line break, not inside a word
        if not later:
            return head
        return (head.rstrip() + "\n\n" + CODE_FURTHER_DOWN + "\n" + "\n\n".join(later))[:limit]

    def _guess_code_language(self, code: str) -> str:
        """Simple heuristic to guess code language for fence annotation."""
        code_lower = code.lower()
        if "import " in code_lower and ("def " in code_lower or "print(" in code_lower):
            return "python"
        if "function " in code_lower or "const " in code_lower or "=>" in code_lower:
            return "javascript"
        if "$" in code and ("Get-" in code or "Set-" in code or "Invoke-" in code):
            return "powershell"
        if "#!/bin/" in code:
            return "bash"
        if "#include" in code:
            return "c"
        if "using System" in code or "namespace " in code:
            return "csharp"
        if code.strip().startswith(("id:", "info:", "title:")):
            return "yaml"
        if "SELECT " in code.upper() or "INSERT " in code.upper():
            return "sql"
        if "<html" in code_lower or "<!doctype" in code_lower:
            return "html"
        return ""

    def _transcribe_image(self, media_file: dict, context_text: str) -> str | None:
        """Transcribe technical content from an image using the active LLM backend."""
        try:
            part = self.client.make_image_part(media_file["path"], media_file["mime"])
            if part is None:
                print(f"[{self.name}] Image transcription not supported by current LLM backend - skipping")
                return None

            prompt = prompts.IMAGE_TRANSCRIPTION.format(context=context_text[:500])
            response_text = self.llm_call(
                prompt, temperature=0.0, json_mode=True, media_parts=[part]
            )
            result = self.parse_json(response_text)
            if result.get("is_technical"):
                transcription = result.get("transcription", "")
                print(f"[{self.name}] Image transcribed: {len(transcription)} chars")
                return transcription
            else:
                print(f"[{self.name}] Image classified as non-technical, skipping")
                return None
        except Exception as e:
            print(f"[{self.name}] Image transcription failed: {e}")
            return None
