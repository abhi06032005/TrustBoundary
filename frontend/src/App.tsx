import React, { useEffect, useState } from 'react';
import { Navbar } from './components/Navbar';
import { OverviewTab } from './components/OverviewTab';
import { LiveAgentTab } from './components/LiveAgentTab';
import { ProvenanceTab } from './components/ProvenanceTab';
import { PolicyTab } from './components/PolicyTab';
import { ComparisonTab } from './components/ComparisonTab';
import { LogsTab } from './components/LogsTab';
import { DecisionReceiptTab } from './components/DecisionReceiptTab';
import { api, BenchmarkSummary } from './services/api';

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState('overview');
  const [summary, setSummary] = useState<BenchmarkSummary | null>(null);
  const [analysis, setAnalysis] = useState<any>(null);
  const [model, setModel] = useState('openai/gpt-oss-20b');

  useEffect(() => {
    // Fetch initial health and summary
    api.getHealth()
      .then((h) => {
        if (h.model) setModel(h.model);
      })
      .catch((err) => console.log('Health check:', err));

    api.getBenchmarkSummary()
      .then((s) => setSummary(s))
      .catch((err) => console.log('Summary not yet available:', err));

    api.getStatisticalAnalysis()
      .then((a) => setAnalysis(a))
      .catch((err) => console.log('Analysis not yet available:', err));
  }, []);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans">
      <Navbar activeTab={activeTab} setActiveTab={setActiveTab} model={model} />

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {activeTab === 'overview' && <OverviewTab summary={summary} analysis={analysis} />}
        {activeTab === 'live' && <LiveAgentTab />}
        {activeTab === 'provenance' && <ProvenanceTab />}
        {activeTab === 'policies' && <PolicyTab />}
        {activeTab === 'comparison' && <ComparisonTab summary={summary} />}
        {activeTab === 'logs' && <LogsTab />}
        {activeTab === 'receipts' && <DecisionReceiptTab />}
      </main>

      <footer className="border-t border-slate-800 bg-slate-900/40 py-6 text-center text-xs text-slate-500 font-mono">
        <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>TrustBoundary Research Project &mdash; CyberSure Application Portfolio</span>
          <span>FastAPI &bull; SQLite &bull; React &bull; Vite &bull; Tailwind CSS</span>
        </div>
      </footer>
    </div>
  );
};

export default App;
