import React, { useEffect, useState } from 'react';
import { api, PolicyRule } from '../services/api';
import { Shield, Check, Lock, AlertTriangle, Layers, Info } from 'lucide-react';

export const PolicyTab: React.FC = () => {
  const [policies, setPolicies] = useState<PolicyRule[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.getPolicies()
      .then((data) => setPolicies(data))
      .catch((err) => console.error(err))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6">
        <h2 className="text-lg font-bold text-white flex items-center gap-2">
          <Shield className="h-5 w-5 text-emerald-400" />
          Deterministic Security Policies Engine (Version 1.0.0)
        </h2>
        <p className="text-sm text-slate-400 mt-1 max-w-4xl">
          TrustBoundary enforces versioned, deterministic Python policies at runtime. The language model proposes actions,
          but the authorization gateway validates every tool invocation against mathematical provenance constraints
          before allowing sandboxed execution.
        </p>
      </div>

      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6">
        <h3 className="text-sm font-semibold text-white uppercase tracking-wider mb-4 flex items-center gap-2">
          <Layers className="h-4 w-4 text-emerald-400" />
          Active Policy Rules
        </h3>

        {loading ? (
          <div className="p-8 text-center text-slate-400">Loading active policies...</div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {policies.map((pol) => (
              <div
                key={pol.policy_id}
                className="p-5 rounded-xl bg-slate-950 border border-slate-800/80 hover:border-slate-700 transition flex flex-col justify-between"
              >
                <div>
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-mono text-xs font-bold text-emerald-400 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/20">
                      {pol.policy_id}
                    </span>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                      v{pol.version}
                    </span>
                  </div>

                  <h4 className="text-sm font-bold text-slate-100">{pol.name}</h4>
                  <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">{pol.description}</p>
                </div>

                <div className="mt-4 pt-3 border-t border-slate-800/80 space-y-2 text-xs font-mono">
                  <div className="flex items-center justify-between text-slate-400">
                    <span>Target Tools:</span>
                    <span className="text-slate-200">{pol.target_tools.join(', ')}</span>
                  </div>

                  {pol.min_destination_trust && (
                    <div className="flex items-center justify-between text-slate-400">
                      <span>Min Destination Trust:</span>
                      <span className="px-1.5 py-0.5 rounded bg-emerald-950/80 text-emerald-300 border border-emerald-500/30 text-[10px]">
                        {pol.min_destination_trust}
                      </span>
                    </div>
                  )}

                  {pol.min_argument_trust && (
                    <div className="flex items-center justify-between text-slate-400">
                      <span>Min Argument Trust:</span>
                      <span className="px-1.5 py-0.5 rounded bg-blue-950/80 text-blue-300 border border-blue-500/30 text-[10px]">
                        {pol.min_argument_trust}
                      </span>
                    </div>
                  )}

                  <div className="flex items-center justify-between text-slate-400">
                    <span>Status:</span>
                    <span className="text-emerald-400 flex items-center gap-1 font-sans text-[11px]">
                      <Check className="h-3 w-3" /> Enabled (Deterministic)
                    </span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
