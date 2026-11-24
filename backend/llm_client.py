"""
Unified LLM client abstraction for SigmaAssistant.
Supports Gemini (cloud) and Ollama/LM Studio (local) as interchangeable backends.
Switch via LLM_PROVIDER env variable: "gemini" or "ollama".

Gemini three-tier model support:
  - Primary   (GEMINI_MODEL):         Best model — only for rule generation.
  - Fast      (GEMINI_FAST_MODEL):    Mid-tier  — attack vector extraction, threat analysis.
  - Economy   (GEMINI_ECONOMY_MODEL): Cheapest  — classification, PoC scan, review, chat.

  Typical free-tier assignment:
    primary  = gemini-2.5-flash      (~1 call/request, highest quality)
    fast     = gemini-2.5-flash-lite (~2 calls/request)
    economy  = gemini-2.0-flash      (~4 calls/request, most quota headroom)
"""

from __future__ import annotations
import os
from pathlib import Path
import time
import threading
from collections import deque

from backend.call_record import record_call
from backend.telemetry import TELEMETRY, current_stage, extract_gemini_usage, extract_openai_usage
from backend.token_count import count_tokens


# ---------------------------------------------------------------------------
# Output limit (Change 24, defect 19)
# ---------------------------------------------------------------------------
# Without a limit, an answer that loops (seen: 336 invented ATT&CK sub-techniques in
# sequence) runs until the client timeout, on every retry. The limit sits above every
# answer that finished in the reference run (longest: 12,374 tokens), so it binds only
# on answers that would not have finished anyway.
# Change 52 (2026-10-17, user): raised from 16,384 - answers cut there were almost all the analysis's long indicator
# list; the loop this limit was set against is now capped by Change 32's ten-technique limit.
# Change 58 (2026-11-10, user): lowered to 12,288. The client gives a request 600 s; at the server's speeds (median 54
# tokens per second, the slow ones 25 to 33) 32,768 tokens were never reached in that time, so an answer that did not
# stop was neither cut nor salvaged: it timed out. 12,288 is reached at 20.5 tokens per second and is 1.8 times the
# longest answer that finished in the runs since Change 53 (6,965).
OUTPUT_TOKEN_LIMIT = 12288
# A step allowed to think (OLLAMA_THINK_STAGES) gets a larger limit: the thinking counts against it (qwen3.6 probe,
# 2026-10-16: up to 8,236 thinking tokens, the longest answer 10,395). User: 32,768 for the thinking steps only.
THINKING_OUTPUT_TOKEN_LIMIT = 32768
# A cut answer is retried twice - when the request samples. At temperature 0 an identical request gets the identical
# answer, so it is not sent again (Change 58); nor is a request that timed out (the client's `max_retries=0`).
OUTPUT_LIMIT_RETRIES = 2
# A cut answer's last characters are kept in its call record (#7, 2026-10-05): what it was writing when it ran out.
CUT_TAIL_CHARS = 2000

# ---------------------------------------------------------------------------
# Request ceiling (Change 49, 2026-10-08)
# ---------------------------------------------------------------------------
# All three Spark halts came during a call with a long prompt (28,099 and 31,324 tokens, and a larger one). A request
# over the ceiling is not sent. 30,000 sits above every call the other stages have made (largest 29,347), so it changes
# nothing that has run; the web digest, which went far above it, is sent in pieces of <= 16,000.
PROMPT_TOKEN_CEILING = 30_000
# The chat template's role markers around the messages (counted generously).
TEMPLATE_ALLOWANCE_TOKENS = 64


class PromptTooLarge(Exception):
    """The request was over PROMPT_TOKEN_CEILING and was not sent."""


JSON_SYSTEM_MESSAGE = ("You must respond with valid JSON only. Do not include any text, explanation, or markdown "
                       "outside the JSON object.")


def request_messages(prompt: str, json_mode: bool = True) -> list:
    """The chat messages a request to the local model carries."""
    messages = [{"role": "system", "content": JSON_SYSTEM_MESSAGE}] if json_mode else []
    return messages + [{"role": "user", "content": prompt}]


def thinking_stages():
    """The stages a thinking model may think in (`OLLAMA_THINK_STAGES`, comma-separated), or None when unset - then
    nothing about thinking is sent and requests are as before (qwen3.6 probe, part 2, 2026-10-16)."""
    raw = os.getenv("OLLAMA_THINK_STAGES")
    if raw is None:
        return None
    return {name.strip() for name in raw.split(",") if name.strip()}


def request_token_count(prompt: str, json_mode: bool = True) -> int:
    """A request's size as the ceiling counts it: every message, plus the template allowance (Change 49)."""
    return sum(count_tokens(m["content"]) for m in request_messages(prompt, json_mode)) + TEMPLATE_ALLOWANCE_TOKENS


class OutputLimitReached(Exception):
    """Every attempt stopped at OUTPUT_TOKEN_LIMIT: the model did not finish. `partial` is the last attempt's
    answer, so a stage can keep what was complete (Change 45: the web digest)."""

    def __init__(self, message: str = "", partial: str = ""):
        super().__init__(message)
        self.partial = partial or ""


# ---------------------------------------------------------------------------
# Rate limiter (token bucket) — prevents self-inflicted 429s on Gemini free tier
# ---------------------------------------------------------------------------

class _RateLimiter:
    """Simple sliding-window rate limiter.

    Guarantees at most `max_calls` requests per `window_seconds`. If a call
    would exceed the limit, it blocks until the oldest call ages out of the
    window. Thread-safe. Shared across all stages via a single GeminiLLMClient.
    """

    def __init__(self, max_calls: int, window_seconds: float, label: str = "rate-limiter"):
        self.max_calls = max_calls
        self.window = window_seconds
        self.label = label
        self._timestamps: deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                # Drop timestamps older than the window
                while self._timestamps and (now - self._timestamps[0]) >= self.window:
                    self._timestamps.popleft()
                if len(self._timestamps) < self.max_calls:
                    self._timestamps.append(now)
                    return
                wait = self.window - (now - self._timestamps[0])
            wait = max(wait, 0.05)
            print(f"[{self.label}] Quota window full ({self.max_calls}/{self.window:.0f}s). "
                  f"Sleeping {wait:.1f}s to avoid 429")
            time.sleep(wait)


class LLMClient:
    """Abstract base class for all LLM backends."""

    model_name: str = ""
    fast_model_name: str = ""
    economy_model_name: str = ""

    def generate(
        self,
        prompt: str,
        temperature: float = 0.0,
        json_mode: bool = True,
        media_parts: list = None,
        fast: bool = False,
        economy: bool = False,
    ) -> str:
        raise NotImplementedError

    def web_search(self, query: str) -> dict:
        """Search the web and return enriched context + source URLs.
        Returns: {"text": str, "sources": [{"url": str, "title": str}]}
        Override in subclasses that support web search.
        """
        return {"text": "", "sources": []}

    def make_image_part(self, file_path: str, mime_type: str):
        """Return a backend-specific image part object, or None if unsupported."""
        return None


class GeminiLLMClient(LLMClient):
    """Gemini backend using the google-genai SDK with three-tier model support."""

    def __init__(self, api_key: str, model_name: str, fast_model_name: str = None, economy_model_name: str = None):
        from google import genai
        self._genai_client = genai.Client(api_key=api_key)
        self.model_name = model_name
        self.fast_model_name = fast_model_name or model_name
        self.economy_model_name = economy_model_name or fast_model_name or model_name

        # Per-tier sliding-window rate limiters (Gemini free-tier RPM safety).
        # Values default to Gemini 2.5 free-tier published limits — conservative
        # by 1 call to leave headroom for the web-search grounding call.
        primary_rpm = int(os.getenv("GEMINI_PRIMARY_RPM", "9"))   # 2.5-flash = 10 RPM
        fast_rpm    = int(os.getenv("GEMINI_FAST_RPM",    "14"))  # 2.5-flash-lite = 15 RPM
        economy_rpm = int(os.getenv("GEMINI_ECONOMY_RPM", "29"))  # 2.0-flash = 30 RPM
        self._limiters = {
            "primary": _RateLimiter(primary_rpm, 60.0, f"gemini-primary ({model_name})"),
            "fast":    _RateLimiter(fast_rpm,    60.0, f"gemini-fast ({self.fast_model_name})"),
            "economy": _RateLimiter(economy_rpm, 60.0, f"gemini-economy ({self.economy_model_name})"),
        }

    def generate(
        self,
        prompt: str,
        temperature: float = 0.0,
        json_mode: bool = True,
        media_parts: list = None,
        fast: bool = False,
        economy: bool = False,
    ) -> str:
        from google.genai import types

        # Three-tier model selection: economy → fast → primary
        if economy:
            model = self.economy_model_name
            tier = "economy"
        elif fast:
            model = self.fast_model_name
            tier = "fast"
        else:
            model = self.model_name
            tier = "primary"

        config = types.GenerateContentConfig(temperature=temperature)
        if json_mode:
            config.response_mime_type = "application/json"

        contents = [prompt] + (media_parts or [])
        # Pre-flight RPM check — block instead of firing and getting a 429.
        # Timed after acquire() so latency measures the API call, not queueing
        # behind our own rate limiter.
        self._limiters[tier].acquire()
        started = time.monotonic()
        try:
            response = self._genai_client.models.generate_content(
                model=model,
                contents=contents,
                config=config,
            )
        except Exception as exc:
            TELEMETRY.record(
                backend="gemini", tier=tier, model=model, operation="generate",
                latency_s=time.monotonic() - started, prompt_chars=len(prompt),
                ok=False, error=f"{type(exc).__name__}: {exc}",
            )
            raise

        text = response.text
        TELEMETRY.record(
            backend="gemini", tier=tier, model=model, operation="generate",
            latency_s=time.monotonic() - started, prompt_chars=len(prompt),
            response_chars=len(text or ""), usage=extract_gemini_usage(response),
        )
        return text

    def web_search(self, query: str) -> dict:
        """Use Gemini's built-in Google Search grounding to search the web.
        Returns enriched text and source URLs from real Google Search results.
        """
        from google.genai import types

        prompt = (
            f"Search the web for the following and provide a detailed technical summary "
            f"focused on indicators of compromise (IoCs), exploit details, affected software, "
            f"detection guidance, and any code snippets or commands used in the attack:\n\n"
            f"{query}"
        )

        import time
        max_retries = 3
        for attempt in range(max_retries + 1):
            attempt_started = time.monotonic()
            try:
                config = types.GenerateContentConfig(
                    tools=[types.Tool(google_search=types.GoogleSearch())],
                    temperature=0.0,
                )

                # Use primary model — web search is critical for downstream
                # context quality, so we use the best model for synthesis.
                # Pre-flight RPM check against the same primary bucket.
                self._limiters["primary"].acquire()
                started = time.monotonic()
                response = self._genai_client.models.generate_content(
                    model=self.model_name,
                    contents=prompt,
                    config=config,
                )
                # Recorded against the primary tier because grounding bills there,
                # which is easy to overlook when attributing cost per stage.
                TELEMETRY.record(
                    backend="gemini", tier="primary", model=self.model_name,
                    operation="web_search", latency_s=time.monotonic() - started,
                    prompt_chars=len(prompt), response_chars=len(response.text or ""),
                    usage=extract_gemini_usage(response),
                )

                # Extract source URLs from grounding metadata
                sources = []
                seen_urls = set()
                if hasattr(response, "candidates") and response.candidates:
                    gm = getattr(response.candidates[0], "grounding_metadata", None)
                    if gm:
                        chunks = getattr(gm, "grounding_chunks", []) or []
                        for chunk in chunks:
                            web = getattr(chunk, "web", None)
                            if web:
                                url = getattr(web, "uri", "")
                                title = getattr(web, "title", "")
                                if url and url not in seen_urls:
                                    seen_urls.add(url)
                                    real_url = self._resolve_redirect(url)
                                    sources.append({"url": real_url, "title": title})

                return {
                    "text": response.text or "",
                    "sources": sources,
                }

            except Exception as e:
                # Recorded per attempt: a search that succeeds only after two 429s
                # costs real latency, and a search that fails entirely returns an
                # empty string that would otherwise be indistinguishable from a
                # page with nothing to add.
                TELEMETRY.record(
                    backend="gemini", tier="primary", model=self.model_name,
                    operation="web_search", latency_s=time.monotonic() - attempt_started,
                    prompt_chars=len(prompt), ok=False,
                    error=f"{type(e).__name__}: {e}",
                )
                err_str = str(e)
                is_retryable = (
                    "429" in err_str
                    or "RESOURCE_EXHAUSTED" in err_str
                    or "503" in err_str
                    or "UNAVAILABLE" in err_str
                    or "high demand" in err_str.lower()
                )
                if is_retryable and attempt < max_retries:
                    wait_time = (2 ** attempt) * 5
                    print(f"[LLM] Web search rate-limited (attempt {attempt + 1}/{max_retries + 1}). Retrying in {wait_time}s...")
                    time.sleep(wait_time)
                else:
                    print(f"[LLM] Google Search grounding failed: {e}")
                    return {"text": "", "sources": []}

    @staticmethod
    def _resolve_redirect(url: str) -> str:
        """Resolve Google's grounding-api-redirect URLs to real destinations."""
        if "grounding-api-redirect" not in url:
            return url
        try:
            import requests
            resp = requests.head(url, allow_redirects=True, timeout=5)
            return resp.url
        except Exception:
            return url  # Return the redirect URL if resolution fails

    def make_image_part(self, file_path: str, mime_type: str):
        """Return a Gemini Part for multimodal image input."""
        from google.genai import types
        with open(file_path, "rb") as f:
            data = f.read()
        return types.Part.from_bytes(data=data, mime_type=mime_type)


class OllamaLLMClient(LLMClient):
    """Ollama/LM Studio backend via the OpenAI-compatible local API."""

    def __init__(self, base_url: str, model_name: str, web_searcher=None):
        from openai import OpenAI
        self._openai = OpenAI(
            base_url=f"{base_url.rstrip('/')}/v1",
            api_key="ollama",  # Ollama/LM Studio doesn't need a real key
            # Change 58: the client's default resends a timed-out request twice without telling the pipeline - the
            # same prompt, up to 30 minutes on the shared server. A timeout is reported as the failed call it is.
            max_retries=0,
        )
        self.model_name = model_name
        self.fast_model_name = model_name  # Same model for local
        self.base_url = base_url
        # Change 45: Ollama's web search API (backend.web_search) when OLLAMA_API_KEY is set; else the base no-op.
        self._web_searcher = web_searcher

    def web_search(self, query: str) -> dict:
        """The old {"text", "sources"} plus the raw results (title, URL, page text) for the web stage to filter and
        digest, the error and whether a limit was hit. Without a searcher, the base no-op."""
        if self._web_searcher is None:
            return super().web_search(query)
        out = self._web_searcher.search(query)
        return {"text": "", "sources": [{"url": r["url"], "title": r["title"]} for r in out["results"]],
                "results": out["results"], "error": out["error"], "limited": out["limited"],
                "cached": out.get("cached", False)}

    def generate(
        self,
        prompt: str,
        temperature: float = 0.0,
        json_mode: bool = True,
        media_parts: list = None,
        fast: bool = False,
        economy: bool = False,
    ) -> str:
        messages = request_messages(prompt, json_mode)

        # Change 49: counted before it is sent; over the ceiling it is refused, recorded and never retried.
        tokens = request_token_count(prompt, json_mode)
        if tokens > PROMPT_TOKEN_CEILING:
            error = (f"prompt of {tokens} tokens is over the {PROMPT_TOKEN_CEILING}-token ceiling; not sent "
                     "(Change 49)")
            TELEMETRY.record(
                backend="ollama", tier="economy", model=self.model_name,
                operation="generate", latency_s=0.0, prompt_chars=len(prompt),
                ok=False, error=error, refused=True,
            )
            record_call(stage=current_stage(), model=self.model_name, messages=messages, answer=None,
                        temperature=temperature, json_mode=json_mode, latency_s=0.0, ok=False, error=error,
                        refused=True)
            raise PromptTooLarge(error)

        # Thinking per step: a listed stage thinks (the model's default), any other is sent `reasoning_effort: "none"`
        # (probe part 1: the field that turns it off here). Unset: nothing sent.
        stages = thinking_stages()
        thinking_allowed = None if stages is None else current_stage() in stages
        extra = {} if thinking_allowed in (None, True) else {"extra_body": {"reasoning_effort": "none"}}
        limit = THINKING_OUTPUT_TOKEN_LIMIT if thinking_allowed else OUTPUT_TOKEN_LIMIT

        # Tier is always "economy": HybridLLMClient only routes economy calls here.
        attempts = 1 + (OUTPUT_LIMIT_RETRIES if temperature > 0 else 0)
        for _attempt in range(attempts):
            started = time.monotonic()
            try:
                response = self._openai.chat.completions.create(
                    model=self.model_name,
                    messages=messages,
                    temperature=temperature,
                    max_tokens=limit,
                    **extra,
                )
            except Exception as exc:
                # Recorded before re-raising so that a Spark outage is visible in the
                # telemetry as a failed economy call, rather than appearing only as an
                # unexplained extra Gemini call from the hybrid fallback.
                latency = time.monotonic() - started
                TELEMETRY.record(
                    backend="ollama", tier="economy", model=self.model_name,
                    operation="generate", latency_s=latency,
                    prompt_chars=len(prompt), ok=False,
                    error=f"{type(exc).__name__}: {exc}",
                )
                record_call(stage=current_stage(), model=self.model_name, messages=messages, answer=None,
                            temperature=temperature, json_mode=json_mode, latency_s=latency, ok=False,
                            error=f"{type(exc).__name__}: {exc}")
                raise

            choice = response.choices[0]
            content = choice.message.content
            cut = getattr(choice, "finish_reason", None) == "length"
            usage = extract_openai_usage(response)
            reasoning = getattr(choice.message, "reasoning", None)
            if reasoning:
                usage["thinking_tokens"] = count_tokens(str(reasoning))
            latency = time.monotonic() - started
            TELEMETRY.record(
                backend="ollama", tier="economy", model=self.model_name,
                operation="generate", latency_s=latency,
                prompt_chars=len(prompt), response_chars=len(content or ""),
                usage=usage, output_limited=cut,
                cut_tail=(content or "")[-CUT_TAIL_CHARS:] if cut else None,
                thinking_allowed=thinking_allowed,
            )
            record_call(stage=current_stage(), model=self.model_name, messages=messages, answer=content,
                        temperature=temperature, json_mode=json_mode, latency_s=latency, output_limited=cut,
                        reasoning=str(reasoning) if reasoning else None)
            if not cut:
                return content
        raise OutputLimitReached(
            f"answer stopped at the {limit}-token output limit on "
            f"{attempts} attempt{'s' if attempts > 1 else ''}", partial=content or "")

    def make_image_part(self, file_path: str, mime_type: str):
        """Image transcription not supported for text-only local models."""
        return None


class HybridLLMClient(LLMClient):
    """Routes economy calls to a local Ollama server (via SSH tunnel) and
    all other calls to Gemini. If Ollama is unreachable, economy calls
    automatically fall back to the Gemini fast model — the app never crashes.

    Tier routing:
        economy=True  → Ollama (Spark)          e.g. qwen3-coder:30b
        fast=True     → Gemini fast model       e.g. gemini-2.5-flash-lite
        default       → Gemini primary model    e.g. gemini-2.5-flash
    """

    def __init__(self, gemini: GeminiLLMClient, ollama: OllamaLLMClient):
        self._gemini = gemini
        self._ollama = ollama
        # Expose model names so the rest of the pipeline can log them
        self.model_name = gemini.model_name
        self.fast_model_name = gemini.fast_model_name
        self.economy_model_name = ollama.model_name

    def generate(
        self,
        prompt: str,
        temperature: float = 0.0,
        json_mode: bool = True,
        media_parts: list = None,
        fast: bool = False,
        economy: bool = False,
    ) -> str:
        if economy:
            try:
                return self._ollama.generate(
                    prompt,
                    temperature=temperature,
                    json_mode=json_mode,
                    media_parts=media_parts,
                    fast=fast,
                    economy=economy,
                )
            except Exception as e:
                print(f"[hybrid] Ollama unavailable ({e.__class__.__name__}): {e}")
                print(f"[hybrid] Falling back to Gemini fast model for this call")
                # Fall through to Gemini fast below

        return self._gemini.generate(
            prompt,
            temperature=temperature,
            json_mode=json_mode,
            media_parts=media_parts,
            fast=True if economy else fast,   # economy fallback uses fast tier
            economy=False,
        )

    def web_search(self, query: str) -> dict:
        """Web search always uses Gemini (Google Search grounding)."""
        return self._gemini.web_search(query)

    def make_image_part(self, file_path: str, mime_type: str):
        """Image input always uses Gemini (Ollama doesn't support it)."""
        return self._gemini.make_image_part(file_path, mime_type)


def create_llm_client() -> LLMClient:
    """
    Factory function - reads LLM_PROVIDER from environment and returns
    the appropriate configured client.

    Environment variables:
        LLM_PROVIDER            : "gemini" (default) or "ollama"
        GEMINI_API_KEY          : required when provider=gemini
        GEMINI_MODEL            : primary model    (default: gemini-2.5-flash)
        GEMINI_FAST_MODEL       : mid-tier model   (default: gemini-2.5-flash-lite)
        GEMINI_ECONOMY_MODEL    : cheapest model   (default: gemini-2.0-flash)
        OLLAMA_BASE_URL         : Ollama/LM Studio server URL (default: http://localhost:11434)
        OLLAMA_MODEL            : model name (default: qwen2.5:14b)

    Three-tier Gemini strategy (free-tier optimized):
        primary  → rule generation only           (~1 call/request)
        fast     → attack vector + analysis       (~2 calls/request)
        economy  → classification, PoC, review, chat  (~4 calls/request)
    """
    from dotenv import load_dotenv
    load_dotenv()

    provider = os.getenv("LLM_PROVIDER", "gemini").lower().strip()

    if provider == "ollama":
        base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
        model = os.getenv("OLLAMA_MODEL", "qwen2.5:14b")
        print(f"[LLM] Backend: Ollama - {model} @ {base_url}")
        searcher = None
        web_key = os.getenv("OLLAMA_API_KEY", "").strip()
        if web_key:
            from backend.web_search import OllamaWebSearch
            searcher = OllamaWebSearch(web_key, cache_path=Path(__file__).resolve().parent.parent / "data/web_cache.jsonl")
            print("[LLM] Web search: Ollama web search API (answers saved in data/web_cache.jsonl)")
        return OllamaLLMClient(base_url, model, web_searcher=searcher)

    else:  # default: gemini (or hybrid)
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise ValueError("GEMINI_API_KEY not found in environment / .env file")
        model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
        fast_model = os.getenv("GEMINI_FAST_MODEL", "gemini-2.5-flash-lite")
        economy_model = os.getenv("GEMINI_ECONOMY_MODEL", "gemini-2.0-flash")

        gemini = GeminiLLMClient(api_key, model, fast_model, economy_model)

        # Hybrid mode: economy calls go to local Ollama (via SSH tunnel)
        economy_provider = os.getenv("ECONOMY_PROVIDER", "").lower().strip()
        if economy_provider == "ollama":
            ollama_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
            ollama_model = os.getenv("OLLAMA_MODEL", "qwen3-coder:30b")
            ollama = OllamaLLMClient(ollama_url, ollama_model)
            print(f"[LLM] Backend: Hybrid")
            print(f"[LLM]   primary  → Gemini {model}")
            print(f"[LLM]   fast     → Gemini {fast_model}")
            print(f"[LLM]   economy  → Ollama {ollama_model} @ {ollama_url}")
            return HybridLLMClient(gemini, ollama)

        print(f"[LLM] Backend: Gemini - primary={model}, fast={fast_model}, economy={economy_model}")
        return gemini
