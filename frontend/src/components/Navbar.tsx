import React from 'react';
import { Shield, Activity, GitBranch, FileText, BarChart3, Database, FileCheck2 } from 'lucide-react';

interface NavbarProps {
  activeTab: string;
  setActiveTab: (tab: string) => void;
  model: string;
}

export const Navbar: React.FC<NavbarProps> = ({ activeTab, setActiveTab, model }) => {
  const tabs = [
    { id: 'overview', label: 'Overview', icon: BarChart3 },
    { id: 'receipts', label: 'Receipts', icon: FileCheck2 },
    { id: 'live', label: 'Live Agent View', icon: Activity },
    { id: 'provenance', label: 'Provenance Explorer', icon: GitBranch },
    { id: 'policies', label: 'Policy Explorer', icon: Shield },
    { id: 'comparison', label: 'Experiment Comparison', icon: FileText },
    { id: 'logs', label: 'Audit Logs', icon: Database },
  ];

  return (
    <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur sticky top-0 z-50">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between gap-4 py-3">
          <div className="flex items-center space-x-3">
            <div className="h-10 w-10 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
              <Shield className="h-6 w-6" />
            </div>
            <div>
              <span className="font-bold text-lg tracking-tight text-white">TrustBoundary</span>
              <p className="text-xs text-slate-400">Prototype Tool-Call Policy Gateway</p>
            </div>
          </div>
          <div className="hidden items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 font-mono text-xs text-slate-300 md:flex">
            <span className="h-2 w-2 rounded-full bg-emerald-400" aria-hidden="true" />
            <span>{model || 'openai/gpt-oss-20b'}</span>
          </div>
        </div>

        <nav aria-label="Dashboard" className="flex gap-1 overflow-x-auto pb-2">
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`flex shrink-0 items-center space-x-2 whitespace-nowrap px-3 py-2 rounded-md text-sm font-medium transition-colors ${
                  isActive
                    ? 'bg-slate-800 text-emerald-400 border border-slate-700'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
                }`}
              >
                <Icon className="h-4 w-4" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </nav>
      </div>
    </header>
  );
};
