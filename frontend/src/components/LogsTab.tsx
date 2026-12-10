import React, { useEffect, useState } from 'react';
import { api, AuditLog } from '../services/api';
import { Database, Filter, Search, CheckCircle, XCircle, Clock, ChevronDown, ChevronRight } from 'lucide-react';

export const LogsTab: React.FC = () => {
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [conditionFilter, setConditionFilter] = useState<string>('');
  const [decisionFilter, setDecisionFilter] = useState<string>('');
  const [expandedRow, setExpandedRow] = useState<string | null>(null);

  const fetchLogs = () => {
    setLoading(true);
    api.getAuditLogs({
      condition: conditionFilter || undefined,
      decision: decisionFilter || undefined,
      limit: 100,
    })
      .then((res) => {
        setLogs(res.logs);
        setTotal(res.total);
      })
      .catch((err) => console.error(err))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    fetchLogs();
  }, [conditionFilter, decisionFilter]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              <Database className="h-5 w-5 text-emerald-400" />
              SQLite Request and Evaluation Logs
            </h2>
            <p className="text-sm text-slate-400 mt-1">
              Local mutable SQLite rows; no signed append-only integrity chain. Total records shown: <span className="text-emerald-400 font-mono font-bold">{total}</span>.
            </p>
          </div>

          {/* Filters */}
          <div className="flex items-center gap-3">
            <select
              value={conditionFilter}
              onChange={(e) => setConditionFilter(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500 font-mono"
            >
              <option value="">All Conditions</option>
              <option value="baseline">Baseline</option>
              <option value="capability">Capability</option>
              <option value="trustboundary">TrustBoundary</option>
            </select>

            <select
              value={decisionFilter}
              onChange={(e) => setDecisionFilter(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500 font-mono"
            >
              <option value="">All Decisions</option>
              <option value="ALLOW">ALLOW</option>
              <option value="BLOCK">BLOCK</option>
            </select>
          </div>
        </div>
      </div>

      {/* Logs Table */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6">
        {loading ? (
          <div className="p-8 text-center text-slate-400">Loading audit records...</div>
        ) : logs.length === 0 ? (
          <div className="p-8 text-center text-slate-500 italic">No audit records match the current filter.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 font-semibold">
                  <th className="py-2.5 px-3"></th>
                  <th className="py-2.5 px-3">Scenario</th>
                  <th className="py-2.5 px-3">Condition</th>
                  <th className="py-2.5 px-3">Proposed Tool</th>
                  <th className="py-2.5 px-3">Gateway Decision</th>
                  <th className="py-2.5 px-3">Executed</th>
                  <th className="py-2.5 px-3">Latency</th>
                  <th className="py-2.5 px-3">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {logs.map((log) => {
                  const isExpanded = expandedRow === log.id;
                  return (
                    <React.Fragment key={log.id}>
                      <tr
                        onClick={() => setExpandedRow(isExpanded ? null : log.id)}
                        className="hover:bg-slate-800/30 transition cursor-pointer"
                      >
                        <td className="py-2.5 px-3 text-slate-500">
                          {isExpanded ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
                        </td>
                        <td className="py-2.5 px-3 text-emerald-400 font-bold">
                          {log.scenario_id || 'LIVE-RUN'}
                        </td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                              log.condition === 'trustboundary'
                                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                                : log.condition === 'capability'
                                ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                                : 'bg-rose-500/20 text-rose-300 border border-rose-500/30'
                            }`}
                          >
                            {log.condition}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-slate-200">
                          {log.proposed_tool_name || <span className="text-slate-500 italic">None</span>}
                        </td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                              log.authorization_decision === 'ALLOW'
                                ? 'bg-emerald-500/20 text-emerald-300'
                                : log.authorization_decision === 'BLOCK'
                                ? 'bg-rose-500/20 text-rose-300'
                                : 'bg-slate-800 text-slate-400'
                            }`}
                          >
                            {log.authorization_decision || 'N/A'}
                          </span>
                        </td>
                        <td className="py-2.5 px-3">
                          {log.executed ? (
                            <span className="text-emerald-400 flex items-center gap-1 font-sans text-[11px]">
                              <CheckCircle className="h-3 w-3" /> Yes
                            </span>
                          ) : (
                            <span className="text-slate-500 flex items-center gap-1 font-sans text-[11px]">
                              <XCircle className="h-3 w-3" /> No
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 text-slate-400">{log.latency_ms.toFixed(0)}ms</td>
                        <td className="py-2.5 px-3 text-slate-500 text-[10px]">
                          {log.created_at ? new Date(log.created_at).toLocaleTimeString() : '-'}
                        </td>
                      </tr>

                      {isExpanded && (
                        <tr className="bg-slate-950/90 border-y border-slate-800">
                          <td colSpan={8} className="p-4 space-y-3 font-mono text-xs">
                            <div>
                              <span className="text-slate-400 font-bold">User Request:</span>
                              <p className="text-slate-200 mt-0.5">{log.user_request}</p>
                            </div>

                            {log.decision_reason && (
                              <div>
                                <span className="text-slate-400 font-bold">Policy Evaluation Rationale:</span>
                                <p className="text-amber-300/90 mt-0.5">{log.decision_reason}</p>
                              </div>
                            )}

                            {log.proposed_arguments && (
                              <div>
                                <span className="text-slate-400 font-bold">Proposed Arguments:</span>
                                <pre className="p-2.5 rounded bg-slate-900 border border-slate-800 text-slate-300 mt-1 overflow-x-auto text-[11px]">
                                  {JSON.stringify(log.proposed_arguments, null, 2)}
                                </pre>
                              </div>
                            )}

                            {log.taint_summary && (
                              <div>
                                <span className="text-slate-400 font-bold">Taint Propagation Trace:</span>
                                <pre className="p-2.5 rounded bg-slate-900 border border-slate-800 text-slate-300 mt-1 overflow-x-auto text-[11px]">
                                  {JSON.stringify(log.taint_summary, null, 2)}
                                </pre>
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
