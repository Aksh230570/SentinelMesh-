"""
llm.py - the ONLY place in SentinelMesh that talks to a language model.

Every agent calls `generate(...)`. Switching provider (Gemini / Groq / Ollama) is a
.env change, not a code change. Every call is logged to data/processed/llm_calls.jsonl
(model name, timestamp, latency, prompt, response) so evaluation runs are reproducible.
The API key is never logged or printed.

.env settings
    LLM_PROVIDER=gemini            # gemini | groq | ollama
    GEMINI_API_KEY=...
    GEMINI_MODEL=gemini-2.5-flash  # check AI Studio for current model names
    GROQ_API_KEY=...               # only if provider=groq
    GROQ_MODEL=llama-3.3-70b-versatile
    OLLAMA_MODEL=llama3.1:8b       # only if provider=ollama
    OLLAMA_URL=http://localhost:11434

Quick test (from the project root):
    python llm.py "Explain a port scan in one sentence."
    python llm.py --list-models        # Gemini: shows model names your key can use
"""
import hashlib
import json
import os
import sys
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")

LOG_PATH = ROOT / "data" / "processed" / "llm_calls.jsonl"
MAX_RETRIES = 4


@dataclass
class LLMResult:
    text: str
    provider: str
    model: str
    timestamp: str
    latency_s: float
    prompt_tokens: int | None = None
    output_tokens: int | None = None


class LLMError(RuntimeError):
    pass


def _env(name, default=None):
    value = os.getenv(name, default)
    return value.strip() if isinstance(value, str) else value


# ---------------------------------------------------------------- providers
def _call_gemini(prompt, system, temperature, json_mode):
    key = _env("GEMINI_API_KEY")
    if not key:
        raise LLMError("GEMINI_API_KEY is empty. Add it to .env")
    from google import genai
    from google.genai import types

    model = _env("GEMINI_MODEL", "gemini-2.5-flash")
    client = genai.Client(api_key=key)
    config = types.GenerateContentConfig(
        system_instruction=system,
        temperature=temperature,
        response_mime_type="application/json" if json_mode else None,
    )
    resp = client.models.generate_content(model=model, contents=prompt, config=config)
    usage = getattr(resp, "usage_metadata", None)
    return (
        resp.text or "",
        model,
        getattr(usage, "prompt_token_count", None),
        getattr(usage, "candidates_token_count", None),
    )


def _call_groq(prompt, system, temperature, json_mode):
    import requests

    key = _env("GROQ_API_KEY")
    if not key:
        raise LLMError("GROQ_API_KEY is empty. Add it to .env")
    model = _env("GROQ_MODEL", "llama-3.3-70b-versatile")
    messages = ([{"role": "system", "content": system}] if system else []) + [
        {"role": "user", "content": prompt}
    ]
    body = {"model": model, "messages": messages, "temperature": temperature}
    if json_mode:
        body["response_format"] = {"type": "json_object"}
    r = requests.post(
        "https://api.groq.com/openai/v1/chat/completions",
        headers={"Authorization": f"Bearer {key}"},
        json=body,
        timeout=120,
    )
    if r.status_code != 200:
        raise _HTTPError(r.status_code, r.text[:300])
    data = r.json()
    usage = data.get("usage", {})
    return (
        data["choices"][0]["message"]["content"],
        model,
        usage.get("prompt_tokens"),
        usage.get("completion_tokens"),
    )


def _call_ollama(prompt, system, temperature, json_mode):
    import requests

    model = _env("OLLAMA_MODEL", "llama3.1:8b")
    url = _env("OLLAMA_URL", "http://localhost:11434")
    messages = ([{"role": "system", "content": system}] if system else []) + [
        {"role": "user", "content": prompt}
    ]
    body = {
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {"temperature": temperature},
    }
    if json_mode:
        body["format"] = "json"
    r = requests.post(f"{url}/api/chat", json=body, timeout=600)
    if r.status_code != 200:
        raise _HTTPError(r.status_code, r.text[:300])
    data = r.json()
    return (
        data["message"]["content"],
        model,
        data.get("prompt_eval_count"),
        data.get("eval_count"),
    )


class _HTTPError(Exception):
    def __init__(self, code, message):
        super().__init__(f"HTTP {code}: {message}")
        self.code = code


PROVIDERS = {"gemini": _call_gemini, "groq": _call_groq, "ollama": _call_ollama}


# ---------------------------------------------------------------- public API
def _status_code(exc):
    for attr in ("code", "status_code"):
        value = getattr(exc, attr, None)
        if isinstance(value, int):
            return value
    return None


def _log(record):
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def generate(prompt, system=None, temperature=0.2, json_mode=False, provider=None):
    """Send one prompt, return an LLMResult. Retries rate-limit and server errors."""
    provider = (provider or _env("LLM_PROVIDER", "gemini")).lower()
    if provider not in PROVIDERS:
        raise LLMError(f"Unknown LLM_PROVIDER '{provider}'. Use: {', '.join(PROVIDERS)}")
    fn = PROVIDERS[provider]

    last_error = None
    for attempt in range(MAX_RETRIES + 1):
        start = time.time()
        try:
            text, model, p_tok, o_tok = fn(prompt, system, temperature, json_mode)
            result = LLMResult(
                text=text,
                provider=provider,
                model=model,
                timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                latency_s=round(time.time() - start, 2),
                prompt_tokens=p_tok,
                output_tokens=o_tok,
            )
            _log(
                {
                    **asdict(result),
                    "temperature": temperature,
                    "json_mode": json_mode,
                    "system": system,
                    "prompt": prompt,
                    "prompt_sha1": hashlib.sha1(prompt.encode()).hexdigest()[:12],
                    "ok": True,
                }
            )
            return result
        except LLMError:
            raise  # configuration problem: retrying will not help
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            code = _status_code(exc)
            retryable = code in (429, 500, 502, 503, 504) or code is None
            _log(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "provider": provider,
                    "ok": False,
                    "error": str(exc)[:300],
                    "attempt": attempt + 1,
                }
            )
            if not retryable or attempt == MAX_RETRIES:
                break
            wait = 30 if code == 429 else 2 ** (attempt + 1)  # free tiers limit per minute
            print(f"[llm] {provider} error ({code}); retrying in {wait}s...", file=sys.stderr)
            time.sleep(wait)
    raise LLMError(f"{provider} failed after retries: {last_error}")


def list_gemini_models():
    key = _env("GEMINI_API_KEY")
    if not key:
        raise LLMError("GEMINI_API_KEY is empty. Add it to .env")
    from google import genai

    client = genai.Client(api_key=key)
    for m in client.models.list():
        actions = getattr(m, "supported_actions", None) or []
        if not actions or "generateContent" in actions:
            print(m.name)


if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] == "--list-models":
        list_gemini_models()
    else:
        question = " ".join(args) or "Reply with the single word: ready"
        out = generate(question)
        print(out.text.strip())
        print(f"\n[{out.provider} | {out.model} | {out.latency_s}s | tokens in/out: "
              f"{out.prompt_tokens}/{out.output_tokens}]")