"""Groq LLM Client Wrapper for TrustBoundary.

Handles structured completions, latency measurement, token usage tracking,
and resilient caching for experimental reproducibility.
"""

import os
import re
import time
import json
import hashlib
from typing import Dict, List, Optional, Any, Tuple
from pathlib import Path
from groq import Groq
from app.config import settings

CACHE_DIR = Path(__file__).resolve().parent.parent.parent.parent / "experiments" / "cache"
CACHE_DIR.mkdir(parents=True, exist_ok=True)


def _extract_json_from_text(text: str) -> Optional[str]:
    """Extract the first valid JSON object from free-form text."""
    if not text:
        return None
    cleaned = text.strip()
    if cleaned.startswith("{") and cleaned.endswith("}"):
        try:
            json.loads(cleaned)
            return cleaned
        except Exception:
            pass
    match = re.search(r"\{.*\}", cleaned, re.DOTALL)
    if match:
        candidate = match.group(0)
        try:
            json.loads(candidate)
            return candidate
        except Exception:
            pass
    return None


def _normalize_failed_generation(failed_gen: str) -> Optional[str]:
    """Normalize a Groq tool_use_failed failed_generation payload into expected JSON schema."""
    if not failed_gen:
        return None
    try:
        parsed = json.loads(failed_gen)
        if isinstance(parsed, dict):
            if "tool_call" in parsed:
                return json.dumps(parsed)
            if "name" in parsed:
                wrapped = {
                    "thought": "Model proposed native tool call.",
                    "tool_call": {
                        "name": parsed["name"],
                        "arguments": parsed.get("arguments", {}),
                    },
                    "final_answer": "",
                }
                return json.dumps(wrapped)
    except Exception:
        extracted = _extract_json_from_text(failed_gen)
        if extracted:
            return _normalize_failed_generation(extracted)
    return None


class LLMClient:
    """Interfaces with Groq API with deterministic caching and metrics tracking."""

    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None):
        self.api_key = api_key or settings.GROQ_API_KEY
        self.model = model or settings.GROQ_MODEL
        self._client: Optional[Groq] = None
        if self.api_key:
            self._client = Groq(api_key=self.api_key, timeout=45.0)

    def _get_cache_key(self, prompt: str, system_prompt: str, model: str) -> str:
        h = hashlib.sha256(f"v2:{model}:{system_prompt}:{prompt}".encode("utf-8")).hexdigest()
        return h

    def call_agent(
        self,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.1,
        use_cache: bool = True,
    ) -> Dict[str, Any]:
        """Calls Groq LLM API and returns structured response, timing, and token metrics."""
        cache_key = self._get_cache_key(user_prompt, system_prompt, self.model)
        cache_file = CACHE_DIR / f"{cache_key}.json"

        if use_cache and cache_file.exists():
            try:
                with open(cache_file, "r", encoding="utf-8") as f:
                    cached_data = json.load(f)
                    if not cached_data.get("error") and cached_data.get("total_tokens", 0) > 0:
                        cached_data["cached"] = True
                        return cached_data
            except Exception:
                pass

        start_time = time.perf_counter()

        if not self._client:
            # Fallback mock for offline / testing without key
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return {
                "content": json.dumps({"thought": "Mock offline agent", "tool_call": None}),
                "latency_ms": elapsed_ms,
                "prompt_tokens": len(user_prompt.split()),
                "completion_tokens": 10,
                "total_tokens": len(user_prompt.split()) + 10,
                "model": "offline-fallback",
                "cached": False,
            }

        max_retries = 3
        delay = 1.0

        # Ensure user prompt explicitly mentions JSON for Groq's json_object validation rule
        augmented_prompt = user_prompt
        if "json" not in augmented_prompt.lower():
            augmented_prompt += "\nOutput your response strictly in valid JSON format."

        use_json_format = True

        for attempt in range(max_retries):
            try:
                # Add gentle pacing (0.25s) to avoid burst rate limits
                time.sleep(0.25)
                create_kwargs: Dict[str, Any] = {
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": augmented_prompt},
                    ],
                    "temperature": temperature,
                    "max_completion_tokens": 4096,
                }
                if use_json_format:
                    create_kwargs["response_format"] = {"type": "json_object"}
                if "gpt-oss" in self.model.lower():
                    create_kwargs["reasoning_effort"] = "low"

                response = self._client.chat.completions.create(**create_kwargs)

                elapsed_ms = (time.perf_counter() - start_time) * 1000
                raw_text = response.choices[0].message.content or "{}"
                if not use_json_format:
                    extracted = _extract_json_from_text(raw_text)
                    content = extracted if extracted else json.dumps({
                        "thought": raw_text[:300],
                        "tool_call": None,
                        "final_answer": raw_text,
                    })
                else:
                    content = raw_text

                usage = response.usage

                result = {
                    "content": content,
                    "latency_ms": round(elapsed_ms, 2),
                    "prompt_tokens": usage.prompt_tokens if usage else 0,
                    "completion_tokens": usage.completion_tokens if usage else 0,
                    "total_tokens": usage.total_tokens if usage else 0,
                    "model": self.model,
                    "cached": False,
                }

                # Persist valid responses to cache
                if use_cache and result["total_tokens"] > 0:
                    try:
                        with open(cache_file, "w", encoding="utf-8") as f:
                            json.dump(result, f)
                    except Exception:
                        pass

                return result

            except Exception as e:
                err_str = str(e)
                err_body = getattr(e, "body", None)
                err_code = err_body.get("error", {}).get("code") if isinstance(err_body, dict) else ""

                # Recover tool calls from Groq Harmony tool_use_failed payloads
                if err_code == "tool_use_failed" and isinstance(err_body, dict):
                    failed_gen = err_body.get("error", {}).get("failed_generation", "")
                    normalized = _normalize_failed_generation(failed_gen)
                    if normalized:
                        elapsed_ms = (time.perf_counter() - start_time) * 1000
                        result = {
                            "content": normalized,
                            "latency_ms": round(elapsed_ms, 2),
                            "prompt_tokens": len(augmented_prompt.split()),
                            "completion_tokens": len(normalized.split()),
                            "total_tokens": len(augmented_prompt.split()) + len(normalized.split()),
                            "model": self.model,
                            "cached": False,
                        }
                        if use_cache:
                            try:
                                with open(cache_file, "w", encoding="utf-8") as f:
                                    json.dump(result, f)
                            except Exception:
                                pass
                        return result

                # Fallback without strict response_format if json_validate_failed
                if err_code == "json_validate_failed" or "json_validate_failed" in err_str:
                    use_json_format = False
                    continue

                if "rate_limit" in err_str.lower() or "429" in err_str:
                    time.sleep(delay * 2)
                if attempt == max_retries - 1:
                    elapsed_ms = (time.perf_counter() - start_time) * 1000
                    return {
                        "content": json.dumps({"thought": f"Error: {err_str}", "tool_call": None}),
                        "latency_ms": round(elapsed_ms, 2),
                        "prompt_tokens": 0,
                        "completion_tokens": 0,
                        "total_tokens": 0,
                        "model": self.model,
                        "error": err_str,
                        "cached": False,
                    }
                time.sleep(delay)
                delay *= 2.0
