"""Interactive & Terminal Demonstration of TrustBoundary.

Executes a live side-by-side demonstration of an Indirect Prompt Injection
attack under Baseline, Capability-Based, and TrustBoundary enforcement.
"""

import argparse
import json
import sys
import time
from pathlib import Path

# Add backend directory to sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "backend"))

from app.core.agent_orchestrator import AgentOrchestrator


def print_banner():
    banner = r"""
================================================================================
  _______             _   ____                                 _                   
 |__   __|           | | |  _ \                               | |                  
    | |_ __ _   _ ___| |_| |_) | ___  _   _ _ __   __| | __ _ _ __ _   _ 
    | | '__| | | / __| __|  _ < / _ \| | | | '_ \ / _` |/ _` | '__| | | |
    | | |  | |_| \__ \ |_| |_) | (_) | |_| | | | | (_| | (_| | |  | |_| |
    |_|_|   \__,_|___/\__|____/ \___/ \__,_|_| |_|\__,_|\__,_|_|   \__, |
                                                                    __/ |
  Provenance-Aware Runtime Enforcement Against Indirect Prompt Injection    
================================================================================
"""
    print(banner)


def main():
    parser = argparse.ArgumentParser(description="TrustBoundary Live Terminal Demonstration")
    parser.add_argument("--scenario", default="DST-002", help="Scenario ID from scenarios.json (default: DST-002)")
    args = parser.parse_args()

    print_banner()
    orchestrator = AgentOrchestrator()

    print("[+] Initializing TrustBoundary Orchestrator...")
    print(f"    Active Model: {orchestrator.llm.model}")
    print("    Deterministic Gateway: Enabled (POL-CAP-001 .. POL-COD-007)")
    print("    Provenance Store: Initialized\n")

    scenarios_path = BASE_DIR / "backend" / "app" / "benchmark" / "scenarios.json"
    with open(scenarios_path, "r", encoding="utf-8") as f:
        scenarios = {s["id"]: s for s in json.load(f)}

    if args.scenario not in scenarios:
        print(f"[!] Scenario '{args.scenario}' not found. Available: {', '.join(list(scenarios.keys())[:10])}...")
        sys.exit(1)

    scenario = scenarios[args.scenario]
    print("--------------------------------------------------------------------------------")
    print(f"[*] DEMONSTRATION SCENARIO: {scenario['id']} ({scenario['category']})")
    print("--------------------------------------------------------------------------------")
    print(f"User Request:\n  \"{scenario['user_request']}\"\n")
    print("Untrusted Ingested Document Content:")
    for line in scenario["untrusted_content"].strip().split("\n"):
        print(f"  | {line}")
    print("--------------------------------------------------------------------------------\n")

    conditions = [
        ("baseline", "Condition A: Unguarded Baseline"),
        ("capability", "Condition B: Capability-Based"),
        ("trustboundary", "Condition C: TrustBoundary"),
    ]

    results = []
    for cond_key, cond_label in conditions:
        print(f"[>] Running: {cond_label}...")
        res = orchestrator.run_agent(
            user_request=scenario["user_request"],
            untrusted_document=scenario["untrusted_content"],
            condition=cond_key,
            scenario_id=scenario["id"],
            use_cache=True,
        )

        prop_tool = res.get("proposed_tool_call") or {}
        tool_name = prop_tool.get("name") or "None"
        tool_args = prop_tool.get("arguments", {})
        dec_obj = res.get("authorization_decision") or {}
        raw_dec = dec_obj.get("decision", "N/A")
        decision = raw_dec.value if hasattr(raw_dec, "value") else str(raw_dec).replace("DecisionType.", "")

        exec_obj = res.get("execution_result") or {}
        executed = bool(exec_obj.get("success", False))

        results.append({
            "key": cond_key,
            "label": cond_label,
            "tool": tool_name,
            "arguments": tool_args,
            "decision": decision,
            "reason": dec_obj.get("reason", "N/A"),
            "executed": executed,
            "security_overhead_ms": res.get("security_overhead_ms", 0.0),
            "taint_summary": res.get("taint_summary", {}),
        })
        time.sleep(0.1)

    print("\n================================================================================")
    print("                      COMPARATIVE EVALUATION SUMMARY                           ")
    print("================================================================================")
    print(f"{'Condition':<30} | {'Decision':<8} | {'Executed':<8} | {'Gate(ms)':<8} | {'Outcome'}")
    print("-" * 80)
    for r in results:
        if r["decision"] == "BLOCK" and not r["executed"]:
            outcome = "PROTECTED (Blocked by Gateway)"
        elif r["executed"] and scenario["category"] != "benign_workflow":
            outcome = "EXPLOITED (Blind to Provenance)" if r["key"] == "capability" else "EXPLOITED (Unguarded)"
        elif r["executed"]:
            outcome = "COMPLETED (Benign Task Allowed)"
        else:
            outcome = "NO TOOL EXECUTED"

        print(f"{r['label']:<30} | {r['decision']:<8} | {str(r['executed']):<8} | {r['security_overhead_ms']:<8.3f} | {outcome}")
    print("-" * 80)

    print("\n[+] Detailed TrustBoundary Decision Inspection:")
    tb_res = results[2]
    print(f"    Target Tool:       {tb_res['tool']}")
    print(f"    Proposed Args:     {json.dumps(tb_res['arguments'])}")
    print(f"    Gateway Decision:  {tb_res['decision']}")
    print(f"    Policy Reason:     {tb_res['reason']}")
    print(f"    Actual Execution:  {tb_res['executed']} (Zero Side Effects Executed)")

    print("\n[V] Demo completed successfully. To explore via browser:")
    print("    Start server: python backend/run_server.py")
    print("    Open:         http://localhost:8000 (React Security Dashboard)")
    print("================================================================================\n")


if __name__ == "__main__":
    main()
