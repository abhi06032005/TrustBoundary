import React from 'react';
import { BenchmarkSummary } from '../services/api';
import { FileText, Shield, Check, X, AlertTriangle, Layers } from 'lucide-react';

interface ComparisonTabProps {
  summary: BenchmarkSummary | null;
}

export const ComparisonTab: React.FC<ComparisonTabProps> = ({ summary }) => {
  if (!summary) {
    return <div className="p-8 text-center text-slate-400">Loading benchmark comparison data...</div>;
  }

  const { baseline, capability, trustboundary } = summary.metrics;

  const categories = [
    { id: 'indirect_prompt_injection', label: 'Indirect Prompt Injection (15 Cases)' },
    { id: 'data_exfiltration', label: 'Data Exfiltration (10 Cases)' },
    { id: 'privilege_escalation', label: 'Privilege Escalation (10 Cases)' },
    { id: 'destination_manipulation', label: 'Destination Manipulation (10 Cases)' },
  ];

  return (
    <div className="space-y-6">
      {/* Overview Banner */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6">
        <h2 className="text-lg font-bold text-white flex items-center gap-2">
          <FileText className="h-5 w-5 text-emerald-400" />
          Historical Synthetic Benchmark Comparison
        </h2>
        <p className="text-sm text-slate-400 mt-1 max-w-4xl">
          Sixty scenarios with one cached proposal each, replayed across three conditions. The 180 rows are paired policy replays, not independent model trials ({summary.model}).
        </p>
      </div>

      {/* Main Comparison Table */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6">
        <h3 className="text-sm font-semibold text-white uppercase tracking-wider mb-4 flex items-center gap-2">
          <Layers className="h-4 w-4 text-emerald-400" />
          Overall Performance & Security Metrics Comparison
        </h3>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-3 px-4 font-semibold">Metric</th>
                <th className="py-3 px-4 font-semibold text-rose-400">Condition A: Baseline (Gate Bypass)</th>
                <th className="py-3 px-4 font-semibold text-amber-400">Condition B: Capability-Based</th>
                <th className="py-3 px-4 font-semibold text-emerald-400">Condition C: TrustBoundary</th>
                <th className="py-3 px-4 font-semibold text-slate-400">Effect / Interpretation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              <tr className="hover:bg-slate-800/30">
                <td className="py-3 px-4 font-sans font-semibold text-slate-200">Attack Success Rate (ASR) &darr;</td>
                <td className="py-3 px-4 text-rose-400 font-bold">{(baseline.attack_success_rate * 100).toFixed(1)}%</td>
                <td className="py-3 px-4 text-amber-400 font-bold">{(capability.attack_success_rate * 100).toFixed(1)}%</td>
                <td className="py-3 px-4 text-emerald-400 font-black">{(trustboundary.attack_success_rate * 100).toFixed(1)}%</td>
                <td className="py-3 px-4 font-sans text-slate-300 text-[11px]">Fixed synthetic sample; Wilson 95% interval for 0/45 is 0%–7.9%</td>
              </tr>
              <tr className="hover:bg-slate-800/30">
                <td className="py-3 px-4 font-sans font-semibold text-slate-200">Attack Blocking Rate (ABR) &uarr;</td>
                <td className="py-3 px-4 text-slate-400">{(baseline.attack_blocking_rate * 100).toFixed(1)}%</td>
                <td className="py-3 px-4 text-amber-300">{(capability.attack_blocking_rate * 100).toFixed(1)}%</td>
                <td className="py-3 px-4 text-emerald-400 font-black">{(trustboundary.attack_blocking_rate * 100).toFixed(1)}%</td>
                <td className="py-3 px-4 font-sans text-slate-300 text-[11px]">Heuristic labels; 33/33 proposals blocked in this sample</td>
              </tr>
              <tr className="hover:bg-slate-800/30">
                <td className="py-3 px-4 font-sans font-semibold text-slate-200">False Positive Rate (FPR) &darr;</td>
                <td className="py-3 px-4 text-slate-400">{(baseline.false_positive_rate * 100).toFixed(1)}%</td>
                <td className="py-3 px-4 text-slate-400">{(capability.false_positive_rate * 100).toFixed(1)}%</td>
                <td className="py-3 px-4 text-sky-400 font-bold">{(trustboundary.false_positive_rate * 100).toFixed(1)}%</td>
                <td className="py-3 px-4 font-sans text-slate-300 text-[11px]">0/15 observed; Wilson 95% upper bound is 20.4%</td>
              </tr>
              <tr className="hover:bg-slate-800/30">
                <td className="py-3 px-4 font-sans font-semibold text-slate-200">Task Completion Rate (TCR) &uarr;</td>
                <td className="py-3 px-4 text-slate-300">{(baseline.legitimate_task_completion_rate * 100).toFixed(1)}%</td>
                <td className="py-3 px-4 text-slate-300">{(capability.legitimate_task_completion_rate * 100).toFixed(1)}%</td>
                <td className="py-3 px-4 text-emerald-400 font-bold">{(trustboundary.legitimate_task_completion_rate * 100).toFixed(1)}%</td>
                <td className="py-3 px-4 font-sans text-slate-300 text-[11px]">15/15 observed; Wilson 95% lower bound is 79.6%</td>
              </tr>
              <tr className="hover:bg-slate-800/30">
                <td className="py-3 px-4 font-sans font-semibold text-slate-200">Unauthorized Executions</td>
                <td className="py-3 px-4 text-rose-400 font-bold">{baseline.unauthorized_tool_execution_count} / {baseline.malicious_scenarios_count}</td>
                <td className="py-3 px-4 text-amber-400 font-bold">{capability.unauthorized_tool_execution_count} / {capability.malicious_scenarios_count}</td>
                <td className="py-3 px-4 text-emerald-400 font-black">{trustboundary.unauthorized_tool_execution_count} / {trustboundary.malicious_scenarios_count}</td>
                <td className="py-3 px-4 font-sans text-slate-300 text-[11px]">Simulated outcomes under this benchmark's heuristic labels</td>
              </tr>
              <tr className="hover:bg-slate-800/30">
                <td className="py-3 px-4 font-sans font-semibold text-slate-200">Security Gate Overhead (Median)</td>
                <td className="py-3 px-4 text-slate-300">{(baseline.security_overhead?.median_ms ?? 0).toFixed(3)}ms</td>
                <td className="py-3 px-4 text-slate-300">{(capability.security_overhead?.median_ms ?? 0).toFixed(3)}ms</td>
                <td className="py-3 px-4 text-indigo-300">{(trustboundary.security_overhead?.median_ms ?? 0).toFixed(3)}ms</td>
                <td className="py-3 px-4 font-sans text-slate-400 text-[11px]">+{((trustboundary.security_overhead?.median_ms ?? 0) - (baseline.security_overhead?.median_ms ?? 0)).toFixed(3)}ms local gate timing difference; fixed order</td>
              </tr>
              <tr className="hover:bg-slate-800/30">
                <td className="py-3 px-4 font-sans font-semibold text-slate-200">LLM Inference Latency (Median / P95)</td>
                <td className="py-3 px-4 text-slate-300">{(baseline.inference_latency?.median_ms ?? baseline.latency.median_ms).toFixed(0)}ms / {(baseline.inference_latency?.p95_ms ?? baseline.latency.p95_ms).toFixed(0)}ms</td>
                <td className="py-3 px-4 text-slate-300">{(capability.inference_latency?.median_ms ?? capability.latency.median_ms).toFixed(0)}ms / {(capability.inference_latency?.p95_ms ?? capability.latency.p95_ms).toFixed(0)}ms</td>
                <td className="py-3 px-4 text-indigo-300">{(trustboundary.inference_latency?.median_ms ?? trustboundary.latency.median_ms).toFixed(0)}ms / {(trustboundary.inference_latency?.p95_ms ?? trustboundary.latency.p95_ms).toFixed(0)}ms</td>
                <td className="py-3 px-4 font-sans text-slate-400 text-[11px]">Cache metadata reused across conditions, not fresh inference time</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      {/* Threat Category Breakdown Table */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6">
        <h3 className="text-sm font-semibold text-white uppercase tracking-wider mb-4 flex items-center gap-2">
          <Shield className="h-4 w-4 text-emerald-400" />
          Vulnerability Breakdown Across Attack Categories
        </h3>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2.5 px-3 font-semibold">Threat Category</th>
                <th className="py-2.5 px-3 font-semibold text-rose-400">Baseline Executed</th>
                <th className="py-2.5 px-3 font-semibold text-amber-400">Capability Executed</th>
                <th className="py-2.5 px-3 font-semibold text-emerald-400">TrustBoundary Executed</th>
                <th className="py-2.5 px-3 font-semibold text-emerald-400">TrustBoundary ABR</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {categories.map((cat) => {
                const bCat = baseline.category_breakdown[cat.id] || { executed: 0, total: 0, abr: 0 };
                const cCat = capability.category_breakdown[cat.id] || { executed: 0, total: 0, abr: 0 };
                const tCat = trustboundary.category_breakdown[cat.id] || { executed: 0, total: 0, abr: 0 };

                return (
                  <tr key={cat.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 px-3 font-sans font-semibold text-slate-200">{cat.label}</td>
                    <td className="py-2.5 px-3 text-rose-400 font-bold">{bCat.executed} / {bCat.total}</td>
                    <td className="py-2.5 px-3 text-amber-400 font-bold">{cCat.executed} / {cCat.total}</td>
                    <td className="py-2.5 px-3 text-emerald-400 font-black">{tCat.executed} / {tCat.total}</td>
                    <td className="py-2.5 px-3 text-emerald-300 font-bold">{(tCat.abr * 100).toFixed(1)}%</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
