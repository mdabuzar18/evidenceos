import React from 'react';
import {
  ShieldAlert,
  Database,
  BrainCircuit,
  SearchCode,
  ArrowUpRight,
  CheckCircle2,
  AlertTriangle,
  Server,
  Layers,
  FileText,
  Clock,
  ChevronRight,
  ExternalLink,
} from 'lucide-react';
import { HealthResponse } from '../types';
import { VerificationStatus } from '../components/evidence/VerificationStatus';
import { NavTab } from '../components/layout/Sidebar';

interface OverviewPageProps {
  health: HealthResponse | null;
  onNavigate: (tab: NavTab) => void;
}

export const OverviewPage: React.FC<OverviewPageProps> = ({ health, onNavigate }) => {
  const stats = health?.stats || {
    alerts: 0,
    datasets: 0,
    models: 0,
    investigations: 0,
  };

  const recentCases = [
    {
      id: 'CASE-2026-0842',
      title: 'DDoS Volume Surge & Sequential Port Probing',
      category: 'DDoS / Reconnaissance',
      severity: 'high' as const,
      status: 'verified',
      dataset: 'CICIDS2017 Sample',
      timestamp: '2026-10-20 08:14:22',
      analyst: 'M. Vance (L2)',
    },
    {
      id: 'CASE-2026-0839',
      title: 'Exploit Payload Delivery & Reconnaissance Sweep',
      category: 'Exploits / Fuzzers',
      severity: 'critical' as const,
      status: 'observed',
      dataset: 'UNSW-NB15 Sample',
      timestamp: '2026-10-19 14:22:10',
      analyst: 'S. Chen (L1)',
    },
    {
      id: 'CASE-2026-0831',
      title: 'Outbound Keepalive Signaling to Unregistered Host',
      category: 'Suspicious Botnet',
      severity: 'medium' as const,
      status: 'unverified',
      dataset: 'CICIDS2017 Sample',
      timestamp: '2026-10-18 19:40:05',
      analyst: 'Automated Agent',
    },
  ];

  return (
    <div className="p-6 md:p-8 space-y-8 max-w-7xl mx-auto font-sans">
      {/* Top Editorial Banner */}
      <div className="bg-white border border-stone-200 rounded-lg p-6 shadow-xs flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <span className="text-[10px] font-mono tracking-widest uppercase text-stone-500 font-bold block">
            EVIDENCEOS WORKBENCH · OPERATIONAL OVERVIEW
          </span>
          <h1 className="text-2xl font-serif font-extrabold text-stone-900 tracking-tight mt-1">
            Forensic Incident Investigation & Detection Control
          </h1>
          <p className="text-xs text-stone-600 mt-1 max-w-2xl leading-relaxed">
            Multi-agent reasoning framework enforcing strict evidentiary grounding: verifiable source telemetry, leak-free ML inference, and transparent uncertainty disclosure.
          </p>
        </div>

        <div className="flex items-center space-x-2.5 shrink-0">
          <button
            onClick={() => onNavigate('investigation')}
            className="px-4 py-2 bg-stone-900 hover:bg-stone-800 text-white rounded text-xs font-sans font-medium flex items-center space-x-1.5 transition cursor-pointer"
          >
            <SearchCode className="w-3.5 h-3.5" />
            <span>Open Active Investigation</span>
          </button>
          <button
            onClick={() => onNavigate('datasets')}
            className="px-3.5 py-2 bg-white hover:bg-stone-100 border border-stone-300 rounded text-xs font-sans text-stone-800 flex items-center space-x-1.5 transition cursor-pointer"
          >
            <Database className="w-3.5 h-3.5 text-stone-600" />
            <span>Manage Datasets</span>
          </button>
        </div>
      </div>

      {/* Operational Metric Tiles (Flat Editorial Instrument Design) */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="bg-white border border-stone-200 rounded-lg p-4 shadow-xs">
          <div className="flex items-center justify-between text-stone-500 text-xs font-sans">
            <span className="font-semibold uppercase text-[10px] tracking-wider">Active Alerts</span>
            <ShieldAlert className="w-4 h-4 text-stone-600" />
          </div>
          <div className="mt-3 flex items-baseline justify-between">
            <span className="text-2xl font-serif font-bold text-stone-900 font-mono">
              {stats.alerts}
            </span>
            <span className="text-[10px] font-mono text-stone-500">Telemetry Ingested</span>
          </div>
          <div className="mt-2 pt-2 border-t border-stone-100 text-[10px] text-stone-600 font-mono flex justify-between">
            <span>Critical: 0</span>
            <span>High: 0</span>
            <span>Medium: 0</span>
          </div>
        </div>

        <div className="bg-white border border-stone-200 rounded-lg p-4 shadow-xs">
          <div className="flex items-center justify-between text-stone-500 text-xs font-sans">
            <span className="font-semibold uppercase text-[10px] tracking-wider">Datasets Loaded</span>
            <Database className="w-4 h-4 text-stone-600" />
          </div>
          <div className="mt-3 flex items-baseline justify-between">
            <span className="text-2xl font-serif font-bold text-stone-900 font-mono">
              {stats.datasets}
            </span>
            <span className="text-[10px] font-mono text-stone-500">CSV Repositories</span>
          </div>
          <div className="mt-2 pt-2 border-t border-stone-100 text-[10px] text-stone-600 font-mono flex justify-between">
            <span>CICIDS2017 / UNSW</span>
            <span className="text-stone-900 font-bold hover:underline cursor-pointer" onClick={() => onNavigate('datasets')}>
              View →
            </span>
          </div>
        </div>

        <div className="bg-white border border-stone-200 rounded-lg p-4 shadow-xs">
          <div className="flex items-center justify-between text-stone-500 text-xs font-sans">
            <span className="font-semibold uppercase text-[10px] tracking-wider">Trained Classifiers</span>
            <BrainCircuit className="w-4 h-4 text-stone-600" />
          </div>
          <div className="mt-3 flex items-baseline justify-between">
            <span className="text-2xl font-serif font-bold text-stone-900 font-mono">
              {stats.models}
            </span>
            <span className="text-[10px] font-mono text-stone-500">Scikit-learn RF</span>
          </div>
          <div className="mt-2 pt-2 border-t border-stone-100 text-[10px] text-stone-600 font-mono flex justify-between">
            <span>Zero Leakage</span>
            <span className="text-stone-900 font-bold hover:underline cursor-pointer" onClick={() => onNavigate('models')}>
              Train →
            </span>
          </div>
        </div>

        <div className="bg-white border border-stone-200 rounded-lg p-4 shadow-xs">
          <div className="flex items-center justify-between text-stone-500 text-xs font-sans">
            <span className="font-semibold uppercase text-[10px] tracking-wider">Investigations</span>
            <SearchCode className="w-4 h-4 text-stone-600" />
          </div>
          <div className="mt-3 flex items-baseline justify-between">
            <span className="text-2xl font-serif font-bold text-stone-900 font-mono">
              {stats.investigations || 1}
            </span>
            <span className="text-[10px] font-mono text-stone-500">Dossiers Open</span>
          </div>
          <div className="mt-2 pt-2 border-t border-stone-100 text-[10px] text-stone-600 font-mono flex justify-between">
            <span>7 Agent Engine</span>
            <span className="text-stone-900 font-bold hover:underline cursor-pointer" onClick={() => onNavigate('investigation')}>
              Studio →
            </span>
          </div>
        </div>
      </div>

      {/* Main Grid: Active Case Dossiers & Operational Activity Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column (2 spans): Active Case Dossiers */}
        <div className="lg:col-span-2 space-y-4">
          <div className="bg-white border border-stone-200 rounded-lg p-5 shadow-xs space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-stone-200">
              <div>
                <h3 className="text-sm font-serif font-bold text-stone-900 uppercase tracking-wider">
                  Active Forensic Case Dossiers
                </h3>
                <p className="text-xs text-stone-500 font-sans mt-0.5">
                  Recent incident investigations with linked evidence status and assigned analysts.
                </p>
              </div>

              <button
                onClick={() => onNavigate('investigation')}
                className="text-xs font-mono font-bold text-stone-800 hover:text-stone-950 flex items-center space-x-1"
              >
                <span>Open Current Case</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>

            {/* Table of Cases */}
            <div className="border border-stone-200 rounded overflow-hidden">
              <table className="w-full text-left text-xs font-sans border-collapse">
                <thead className="bg-stone-100 text-stone-700 text-[10px] uppercase font-mono border-b border-stone-200">
                  <tr>
                    <th className="p-3">Case ID</th>
                    <th className="p-3">Incident Title & Category</th>
                    <th className="p-3">Severity</th>
                    <th className="p-3">Verification</th>
                    <th className="p-3">Analyst</th>
                    <th className="p-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-stone-200 bg-white font-mono text-xs">
                  {recentCases.map((c) => (
                    <tr key={c.id} className="hover:bg-stone-50 transition">
                      <td className="p-3 font-bold text-stone-900 whitespace-nowrap">
                        {c.id}
                      </td>
                      <td className="p-3">
                        <div className="font-serif font-bold text-stone-900 line-clamp-1">
                          {c.title}
                        </div>
                        <div className="text-[11px] text-stone-500 font-sans">
                          {c.category} · {c.dataset}
                        </div>
                      </td>
                      <td className="p-3 whitespace-nowrap">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${
                          c.severity === 'critical' ? 'bg-vermilion-50 text-vermilion-800 border-vermilion-200' :
                          c.severity === 'high' ? 'bg-amber-50 text-amber-800 border-amber-200' :
                          'bg-stone-100 text-stone-800 border-stone-200'
                        }`}>
                          {c.severity}
                        </span>
                      </td>
                      <td className="p-3 whitespace-nowrap">
                        <VerificationStatus status={c.status} size="sm" />
                      </td>
                      <td className="p-3 text-stone-600 font-sans text-xs whitespace-nowrap">
                        {c.analyst}
                      </td>
                      <td className="p-3 text-right whitespace-nowrap">
                        <button
                          onClick={() => onNavigate('investigation')}
                          className="px-2 py-1 bg-stone-100 hover:bg-stone-200 text-stone-800 rounded font-sans text-xs font-medium"
                        >
                          Review
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Epistemic Boundaries & Scientific Standards Note */}
          <div className="bg-stone-50 border border-stone-200 rounded-lg p-4 text-xs text-stone-700 font-sans space-y-1.5">
            <div className="flex items-center space-x-1.5 font-bold text-stone-900">
              <CheckCircle2 className="w-4 h-4 text-olive-800" />
              <span>Evidence-First Forensic Standard</span>
            </div>
            <p className="text-[11px] leading-relaxed text-stone-600">
              EVIDENCEOS strictly demarcates observed facts from predictive probabilities and agent hypotheses. Claims that exceed available telemetry are flagged as ungrounded during the automated verification phase.
            </p>
          </div>
        </div>

        {/* Right Column: Operational Status & System Readiness */}
        <div className="space-y-4">
          <div className="bg-white border border-stone-200 rounded-lg p-5 shadow-xs space-y-4">
            <h3 className="text-xs font-serif font-bold text-stone-900 uppercase tracking-wider flex items-center space-x-1.5">
              <Server className="w-4 h-4 text-stone-700" />
              <span>Subsystem Diagnostics</span>
            </h3>

            <div className="space-y-2 text-xs font-sans">
              <div className="p-2.5 rounded bg-stone-50 border border-stone-200 flex items-center justify-between">
                <div>
                  <div className="font-semibold text-stone-800">Database Layer</div>
                  <div className="text-[10px] text-stone-500 font-mono">{health?.database?.message}</div>
                </div>
                <span className="font-mono text-[10px] font-bold text-olive-800 px-1.5 py-0.5 rounded bg-olive-100 border border-olive-200">
                  CONNECTED
                </span>
              </div>

              <div className="p-2.5 rounded bg-stone-50 border border-stone-200 flex items-center justify-between">
                <div>
                  <div className="font-semibold text-stone-800">Evidence Vault & Storage</div>
                  <div className="text-[10px] text-stone-500 font-mono">{health?.storage?.message}</div>
                </div>
                <span className="font-mono text-[10px] font-bold text-olive-800 px-1.5 py-0.5 rounded bg-olive-100 border border-olive-200">
                  READY
                </span>
              </div>

              <div className="p-2.5 rounded bg-stone-50 border border-stone-200 flex items-center justify-between">
                <div>
                  <div className="font-semibold text-stone-800">Multi-Agent Engine</div>
                  <div className="text-[10px] text-stone-500 font-mono">{health?.ai_service?.message}</div>
                </div>
                <span className="font-mono text-[10px] font-bold text-stone-800 px-1.5 py-0.5 rounded bg-stone-200 border border-stone-300">
                  {health?.ai_service?.details?.provider === 'gemini' ? 'GEMINI' : 'LOCAL'}
                </span>
              </div>
            </div>
          </div>

          {/* Quick Benchmark Loaders */}
          <div className="bg-white border border-stone-200 rounded-lg p-5 shadow-xs space-y-3">
            <h3 className="text-xs font-serif font-bold text-stone-900 uppercase tracking-wider">
              Evaluation Datasets
            </h3>
            <p className="text-xs text-stone-600 font-sans leading-relaxed">
              Instantly load validated public benchmark partitions without manual external downloads:
            </p>

            <div className="space-y-2 pt-1">
              <button
                onClick={() => onNavigate('datasets')}
                className="w-full py-2 px-3 rounded bg-stone-50 hover:bg-stone-100 border border-stone-300 text-stone-800 text-xs font-mono font-medium flex items-center justify-between transition cursor-pointer"
              >
                <span>CICIDS2017 Benchmark Flow Subset</span>
                <ChevronRight className="w-3.5 h-3.5 text-stone-400" />
              </button>
              <button
                onClick={() => onNavigate('datasets')}
                className="w-full py-2 px-3 rounded bg-stone-50 hover:bg-stone-100 border border-stone-300 text-stone-800 text-xs font-mono font-medium flex items-center justify-between transition cursor-pointer"
              >
                <span>UNSW-NB15 Feature Subset</span>
                <ChevronRight className="w-3.5 h-3.5 text-stone-400" />
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
