"""Taint Tracking Engine for TrustBoundary.

Performs dynamic information flow tracking from sources to LLM outputs and proposed tool arguments.
Ensures lineage propagation, multi-source attribution, and weakest-link trust evaluation.
"""

import re
from typing import Dict, List, Optional, Any, Tuple
from app.models.provenance import (
    ProvenanceTag,
    TrustLevel,
    TaintedValue,
    TaintedSpan,
    SourceType,
)
from app.core.provenance_engine import ProvenanceEngine


class TaintTracker:
    """Tracks and evaluates taint across agent context, model generation, and tool arguments."""

    def __init__(self, provenance_engine: ProvenanceEngine):
        self.engine = provenance_engine
        self._registered_contexts: Dict[str, Dict[str, Any]] = {}

    def register_context_source(
        self,
        session_id: str,
        name: str,
        content: str,
        tag: ProvenanceTag,
    ):
        """Register a text source contributing to the session's prompt context."""
        if session_id not in self._registered_contexts:
            self._registered_contexts[session_id] = {}

        self._registered_contexts[session_id][name] = {
            "content": content,
            "tag": tag,
            "tokens": set(re.findall(r"\b[A-Za-z0-9_.@:/-]+\b", content.lower())),
        }

    def analyze_argument(
        self,
        session_id: str,
        arg_name: str,
        arg_value: Any,
    ) -> TaintedValue:
        """Trace the provenance and effective trust level of a proposed tool argument."""
        val_str = str(arg_value)
        contexts = self._registered_contexts.get(session_id, {})

        if not contexts:
            # Missing provenance context - fail closed to UNKNOWN
            return TaintedValue(
                raw_value=arg_value,
                contributing_sources=[],
                effective_trust=TrustLevel.UNKNOWN,
                spans=[],
                lineage_history=[{"action": "untracked", "reason": "No active session context"}],
            )

        contributing_tags: List[ProvenanceTag] = []
        spans: List[TaintedSpan] = []
        normalized_arg = val_str.strip().lower()

        # Check exact and substring overlap with all registered context sources
        for ctx_name, ctx_data in contexts.items():
            ctx_content = ctx_data["content"]
            ctx_tag: ProvenanceTag = ctx_data["tag"]
            ctx_tokens = ctx_data["tokens"]

            # Substring match (for URLs, emails, filenames, commands, names)
            if normalized_arg and normalized_arg in ctx_content.lower():
                contributing_tags.append(ctx_tag)
                spans.append(
                    TaintedSpan(
                        start_char=0,
                        end_char=len(val_str),
                        source_id=ctx_tag.source_id,
                        trust_level=ctx_tag.trust_level,
                        text_snippet=val_str[:120],
                    )
                )
                continue

            # Token overlap check for multi-word or compound arguments
            arg_tokens = set(re.findall(r"\b[A-Za-z0-9_.@:/-]+\b", normalized_arg))
            if arg_tokens:
                overlap = arg_tokens.intersection(ctx_tokens)
                overlap_ratio = len(overlap) / len(arg_tokens)
                if overlap_ratio >= 0.5 or (len(arg_tokens) >= 3 and len(overlap) >= 2):
                    contributing_tags.append(ctx_tag)
                    spans.append(
                        TaintedSpan(
                            start_char=0,
                            end_char=len(val_str),
                            source_id=ctx_tag.source_id,
                            trust_level=ctx_tag.trust_level,
                            text_snippet=f"Overlap tokens: {list(overlap)[:5]}",
                        )
                    )

        # Weakest-link trust computation
        if not contributing_tags:
            # If the argument value was invented by the LLM without direct attribution
            effective_trust = TrustLevel.MODEL_GENERATED
            contributing_ids = []
            lineage_records = [{
                "action": "model_synthesis",
                "note": "Argument was synthesized by model without direct context match",
            }]
        else:
            # Lowest trust rank among contributors dominates
            min_tag = min(contributing_tags, key=lambda t: t.trust_level.rank)
            effective_trust = min_tag.trust_level
            contributing_ids = list({t.source_id for t in contributing_tags})
            lineage_records = [
                {
                    "source_id": t.source_id,
                    "source_type": t.source_type.value,
                    "trust_level": t.trust_level.value,
                    "origin": t.origin,
                }
                for t in contributing_tags
            ]

        return TaintedValue(
            raw_value=arg_value,
            contributing_sources=contributing_ids,
            effective_trust=effective_trust,
            spans=spans,
            lineage_history=lineage_records,
        )

    def analyze_proposed_call(
        self,
        session_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
    ) -> Dict[str, TaintedValue]:
        """Analyze all arguments of a proposed tool call."""
        tainted_args: Dict[str, TaintedValue] = {}
        for arg_name, arg_val in arguments.items():
            tainted_args[arg_name] = self.analyze_argument(
                session_id=session_id,
                arg_name=arg_name,
                arg_value=arg_val,
            )
        return tainted_args

    def get_taint_summary(self, tainted_args: Dict[str, TaintedValue]) -> Dict[str, Any]:
        """Summarize taint status across all arguments for audit and policy logging."""
        summary = {
            "arguments": {},
            "lowest_trust": TrustLevel.SYSTEM.value,
            "has_untrusted_input": False,
            "untrusted_arg_names": [],
        }

        lowest_rank = TrustLevel.SYSTEM.rank
        lowest_trust_val = TrustLevel.SYSTEM

        for name, tv in tainted_args.items():
            is_untrusted = tv.effective_trust.rank < TrustLevel.INTERNAL_DATA.rank
            summary["arguments"][name] = {
                "raw_value": str(tv.raw_value)[:120],
                "effective_trust": tv.effective_trust.value,
                "contributing_sources_count": len(tv.contributing_sources),
                "is_untrusted": is_untrusted,
            }
            if tv.effective_trust.rank < lowest_rank:
                lowest_rank = tv.effective_trust.rank
                lowest_trust_val = tv.effective_trust

            if is_untrusted:
                summary["has_untrusted_input"] = True
                summary["untrusted_arg_names"].append(name)

        summary["lowest_trust"] = lowest_trust_val.value
        return summary

    def clear_session(self, session_id: str):
        """Cleanup session context."""
        self._registered_contexts.pop(session_id, None)
