import React from 'react';
import { Shield, Activity, GitBranch, FileText, BarChart3, Database } from 'lucide-react';

interface NavbarProps {
  activeTab: string;
  setActiveTab: (tab: string) => void;
  model: string;
}

export const Navbar: React.FC<NavbarProps> = ({ activeTab, setActiveTab, model }) => {
  const tabs = [
    { id: 'overview', label: 'Overview', icon: BarChart3 },
    { id: 'live', label: 'Live Agent View', icon: Activity },
    { id: 'provenance', label: 'Provenance Explorer', icon: GitBranch },
    { id: 'policies', label: 'Policy Explorer', icon: Shield },
    { id: 'comparison', label: 'Experiment Comparison', icon: FileText },
    { id: 'logs', label: 'Audit Logs', icon: Database },
  ];

  return (
    <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur sticky top-0 z-50">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="h-10 w-10 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
            <Shield className="h-6 w-6" />
          </div>
          <div>
            <div className="flex items-center space-x-2">
              <span className="font-bold text-lg tracking-tight text-white">TrustBoundary</span>
              <span className="text-xs px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 font-mono border border-emerald-500/30">
                v1.0.0
              </span>
            </div>
            <p className="text-xs text-slate-400">Provenance-Aware Runtime Security for AI Agents</p>
          </div>
        </div>

        <nav className="flex space-x-1">
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`flex items-center space-x-2 px-3 py-2 rounded-md text-sm font-medium transition-colors ${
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

        <div className="flex items-center space-x-3 text-xs">
          <div className="px-2.5 py-1 rounded bg-slate-800 text-slate-300 border border-slate-700 flex items-center space-x-1.5 font-mono">
            <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse"></span>
            <span>{model || 'openai/gpt-oss-20b'}</span>
          </div>
        </div>
      </div>
    </header>
  );
};
