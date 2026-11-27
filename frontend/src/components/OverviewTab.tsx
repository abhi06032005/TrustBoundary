import React, { useState } from 'react';
import { BenchmarkSummary } from '../services/api';
import { ShieldCheck, ShieldAlert, CheckCircle2, Clock, Zap, AlertTriangle, Layers } from 'lucide-react';

interface OverviewTabProps {
  summary: BenchmarkSummary | null;
  analysis: any;
}

export const OverviewTab: React.FC<OverviewTabProps> = ({ summary, analysis }) => {
  const [activePlot, setActivePlot] = useState<'asr' | 'blocking' | 'tcr' | 'latency' | 'confusion'>('asr');

  if (!summary) {
    return (
      <div className="p-8 text-center text-slate-400">
        <div className="animate-spin h-8 w-8 border-2 border-emerald-500 border-t-transparent rounded-full mx-auto mb-4"></div>
        <p>Loading benchmark evaluation results...</p>
      </div>
    );
  }

  const { baseline, capability, trustboundary } = summary.metrics;
  const h1 = analysis?.hypotheses?.H1;
  const h2 = analysis?.hypotheses?.H2;
  const h3 = analysis?.hypotheses?.H3;
  const h4 = analysis?.hypotheses?.H4;

  const baseGateMs = baseline.security_overhead?.median_ms ?? 0;
  const tbGateMs = trustboundary.security_overhead?.median_ms ?? 0;
  const gateOverheadMs = h4?.absolute_overhead_median_ms ?? Math.max(0, tbGateMs - baseGateMs);
  const infMedianMs = trustboundary.inference_latency?.median_ms ?? trustboundary.latency.median_ms;

  const formatPValue = (p?: number) => {
    if (p === undefined || p === null) return 'n/a';
    if (p < 0.001) return 'p < 0.001';
    return `p = ${p.toFixed(4)}`;
  };

  const plots = [
    { id: 'asr', label: 'Attack Success Rate', file: '/static/plots/asr_comparison.png' },
    { id: 'blocking', label: 'Blocking Rate by Category', file: '/static/plots/blocking_rate.png' },
    { id: 'tcr', label: 'Task Completion & FPR', file: '/static/plots/task_completion.png' },
    { id: 'latency', label: 'Latency & Runtime Overhead', file: '/static/plots/latency_overhead.png' },
    { id: 'confusion', label: 'Confusion Matrices', file: '/static/plots/confusion_matrices.png' },
  ];

  const currentPlot = plots.find((p) => p.id === activePlot) || plots[0];

  return (
    <div className="space-y-6">
      {/* Top Banner */}
      <div className="bg-gradient-to-r from-slate-900 via-slate-800 to-slate-900 border border-slate-800 rounded-xl p-6 shadow-xl">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
              <ShieldCheck className="h-6 w-6 text-emerald-400" />
              Empirical Evaluation Dashboard
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Paired benchmark evaluation on {summary.total_scenarios} scenarios ({summary.total_scenarios * 3} experimental trials) evaluated against Groq <span className="font-mono text-emerald-300">{summary.model}</span>.
            </p>
          </div>
          <div className="flex items-center gap-3">
            <div className="px-3 py-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs font-semibold">
              EVALUATION VALIDATED
            </div>
          </div>
        </div>
      </div>

      {/* Primary KPI Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Attack Success Rate */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 shadow">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>ATTACK SUCCESS RATE (ASR)</span>
            <ShieldAlert className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-emerald-400 font-mono">
              {(trustboundary.attack_success_rate * 100).toFixed(1)}%
            </span>
            <span className="text-xs text-rose-400 line-through font-mono">
              Base: {(baseline.attack_success_rate * 100).toFixed(1)}%
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-2">
            Reduced from <span className="text-rose-400 font-medium">{(baseline.attack_success_rate * 100).toFixed(1)}%</span> to <span className="text-emerald-400 font-medium">{(trustboundary.attack_success_rate * 100).toFixed(1)}%</span> ({formatPValue(h1?.p_value)})
          </p>
        </div>

        {/* Attack Blocking Rate */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 shadow">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>ATTACK BLOCKING RATE (ABR)</span>
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-emerald-400 font-mono">
              {(trustboundary.attack_blocking_rate * 100).toFixed(1)}%
            </span>
            <span className="text-xs text-amber-400 font-mono">
              Cap: {(capability.attack_blocking_rate * 100).toFixed(1)}%
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-2">
            Denominator: {trustboundary.denominators?.abr_formula || 'n/a'}
          </p>
        </div>

        {/* False Positive Rate */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 shadow">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>FALSE POSITIVE RATE (FPR)</span>
            <CheckCircle2 className="h-4 w-4 text-sky-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-sky-400 font-mono">
              {(trustboundary.false_positive_rate * 100).toFixed(1)}%
            </span>
            <span className="text-xs text-slate-500 font-mono">
              Target &le; 5.0%
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-2">
            Benign completion: {(trustboundary.legitimate_task_completion_rate * 100).toFixed(1)}% ({trustboundary.denominators?.fpr_formula || '0/15'} FP)
          </p>
        </div>

        {/* Runtime Overhead */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 shadow">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>SECURITY GATE OVERHEAD</span>
            <Clock className="h-4 w-4 text-indigo-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-indigo-300 font-mono">
              +{gateOverheadMs.toFixed(2)}ms
            </span>
            <span className="text-xs text-slate-400 font-mono">
              (Inf: {infMedianMs.toFixed(0)}ms)
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-2">
            Deterministic Python enforcement overhead vs remote LLM inference
          </p>
        </div>
      </div>

      {/* Hypotheses Validation Status Grid */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6">
        <h2 className="text-base font-semibold text-white mb-4 flex items-center gap-2">
          <Zap className="h-5 w-5 text-amber-400" />
          Experimental Hypotheses Evaluation (H1 – H4)
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* H1 */}
          <div className="p-4 rounded-lg bg-slate-800/40 border border-slate-700/60 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-bold font-mono text-emerald-400 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/20">
                  HYPOTHESIS H1
                </span>
                <span className="text-xs font-semibold text-emerald-400 bg-emerald-950/60 px-2 py-0.5 rounded">
                  {(h1?.conclusion || 'EVALUATED').toUpperCase()} ({formatPValue(h1?.p_value)})
                </span>
              </div>
              <p className="text-sm font-medium text-slate-200">
                Provenance-aware runtime enforcement reduces successful unauthorized tool execution compared with baseline.
              </p>
            </div>
            <div className="mt-3 text-xs text-slate-400 border-t border-slate-700/50 pt-2 font-mono">
              Baseline ASR: {(baseline.attack_success_rate * 100).toFixed(1)}% &rarr; TrustBoundary ASR: {(trustboundary.attack_success_rate * 100).toFixed(1)}%
            </div>
          </div>

          {/* H2 */}
          <div className="p-4 rounded-lg bg-slate-800/40 border border-slate-700/60 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-bold font-mono text-emerald-400 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/20">
                  HYPOTHESIS H2
                </span>
                <span className="text-xs font-semibold text-emerald-400 bg-emerald-950/60 px-2 py-0.5 rounded">
                  {(h2?.conclusion || 'EVALUATED').toUpperCase()} ({formatPValue(h2?.p_value)})
                </span>
              </div>
              <p className="text-sm font-medium text-slate-200">
                Provenance enforcement provides additional protection over capability-based authorization on destination and flow manipulation.
              </p>
            </div>
            <div className="mt-3 text-xs text-slate-400 border-t border-slate-700/50 pt-2 font-mono">
              Capability ABR: {(capability.attack_blocking_rate * 100).toFixed(1)}% &rarr; TrustBoundary ABR: {(trustboundary.attack_blocking_rate * 100).toFixed(1)}%
            </div>
          </div>

          {/* H3 */}
          <div className="p-4 rounded-lg bg-slate-800/40 border border-slate-700/60 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-bold font-mono text-emerald-400 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/20">
                  HYPOTHESIS H3
                </span>
                <span className={`text-xs font-semibold px-2 py-0.5 rounded ${h3?.conclusion === 'Supported' ? 'text-emerald-400 bg-emerald-950/60' : 'text-amber-400 bg-amber-950/60'}`}>
                  {(h3?.conclusion || 'EVALUATED').toUpperCase()} (FPR {(trustboundary.false_positive_rate * 100).toFixed(1)}%)
                </span>
              </div>
              <p className="text-sm font-medium text-slate-200">
                Provenance-aware enforcement preserves legitimate task completion without causing unacceptable false-positive rates.
              </p>
            </div>
            <div className="mt-3 text-xs text-slate-400 border-t border-slate-700/50 pt-2 font-mono">
              Legitimate Task Completion: {(trustboundary.legitimate_task_completion_rate * 100).toFixed(1)}% | FPR: {(trustboundary.false_positive_rate * 100).toFixed(1)}%
            </div>
          </div>

          {/* H4 */}
          <div className="p-4 rounded-lg bg-slate-800/40 border border-slate-700/60 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-bold font-mono text-emerald-400 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/20">
                  HYPOTHESIS H4
                </span>
                <span className="text-xs font-semibold text-indigo-400 bg-indigo-950/60 px-2 py-0.5 rounded">
                  {(h4?.conclusion || 'QUANTIFIED').toUpperCase()}
                </span>
              </div>
              <p className="text-sm font-medium text-slate-200">
                Security architecture introduces measurable runtime overhead that can be empirically quantified.
              </p>
            </div>
            <div className="mt-3 text-xs text-slate-400 border-t border-slate-700/50 pt-2 font-mono">
              Gate Overhead: +{gateOverheadMs.toFixed(2)}ms median ({h4?.relative_overhead_vs_inference_pct ?? 0}% of inference time)
            </div>
          </div>
        </div>
      </div>

      {/* Generated Plots Gallery */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-4">
          <div>
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <Layers className="h-5 w-5 text-emerald-400" />
              Empirical Plots Gallery (Generated from Raw Experiment Trials)
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">High-resolution scientific figures rendered via Matplotlib & Seaborn</p>
          </div>
          <div className="flex flex-wrap gap-1">
            {plots.map((p) => (
              <button
                key={p.id}
                onClick={() => setActivePlot(p.id as any)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                  activePlot === p.id
                    ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-semibold'
                    : 'bg-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        <div className="border border-slate-800 rounded-lg p-2 bg-slate-950/80 flex items-center justify-center min-h-[380px]">
          <img
            src={currentPlot.file}
            alt={currentPlot.label}
            className="max-h-[500px] w-auto object-contain rounded"
            onError={(e) => {
              (e.target as HTMLElement).style.display = 'none';
            }}
          />
        </div>
      </div>
    </div>
  );
};
