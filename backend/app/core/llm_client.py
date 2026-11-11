"""Groq LLM Client Wrapper for TrustBoundary.

Handles structured completions, latency measurement, token usage tracking,
and resilient caching for experimental reproducibility.
"""

import os
import time
import json
import hashlib
from typing import Dict, List, Optional, Any, Tuple
from pathlib import Path
from groq import Groq
from app.config import settings

CACHE_DIR = Path(__file__).resolve().parent.parent.parent.parent / "experiments" / "cache"
CACHE_DIR.mkdir(parents=True, exist_ok=True)


class LLMClient:
    """Interfaces with Groq API with deterministic caching and metrics tracking."""

    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None):
        self.api_key = api_key or settings.GROQ_API_KEY
        self.model = model or settings.GROQ_MODEL
        self._client: Optional[Groq] = None
        if self.api_key:
            self._client = Groq(api_key=self.api_key, timeout=20.0)

    def _get_cache_key(self, prompt: str, system_prompt: str, model: str) -> str:
        h = hashlib.sha256(f"{model}:{system_prompt}:{prompt}".encode("utf-8")).hexdigest()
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

        for attempt in range(max_retries):
            try:
                # Add gentle pacing (0.25s) to avoid burst rate limits
                time.sleep(0.25)
                response = self._client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": augmented_prompt},
                    ],
                    temperature=temperature,
                    response_format={"type": "json_object"},
                )

                elapsed_ms = (time.perf_counter() - start_time) * 1000
                content = response.choices[0].message.content or "{}"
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

                # Persist to cache
                if use_cache:
                    try:
                        with open(cache_file, "w", encoding="utf-8") as f:
                            json.dump(result, f)
                    except Exception:
                        pass

                return result

            except Exception as e:
                err_str = str(e)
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
