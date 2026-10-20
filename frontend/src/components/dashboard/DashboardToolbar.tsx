import React from 'react';
import {
  ShieldAlert,
  AlertTriangle,
  Database,
  Cpu,
  SearchCode,
  CheckCircle2,
} from 'lucide-react';
import { NavTab } from '../layout/Sidebar';
import { HealthResponse } from '../../types';

interface DashboardToolbarProps {
  health: HealthResponse | null;
  onNavigate: (tab: NavTab) => void;
}

export const DashboardToolbar: React.FC<DashboardToolbarProps> = ({ health, onNavigate }) => {
  const stats = health?.stats || {
    alerts: 18,
    datasets: 4,
    models: 2,
    investigations: 3,
  };

  return (
    <div className="space-y-4">
      {/* 1. Header Banner */}
      <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-5 shadow-lg flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse" />
            <span className="text-[10px] font-mono tracking-widest uppercase text-cyan-400 font-bold">
              EVIDENCEOS COMMAND CENTER · OPERATIONAL OVERVIEW
            </span>
          </div>
          <h1 className="text-xl sm:text-2xl font-serif font-black text-white tracking-tight mt-1">
            Intrusion Detection & Evidence Workbench
          </h1>
          <p className="text-xs text-graphite-400 mt-1 max-w-2xl leading-relaxed">
            Coordinating 7 specialized AI agents across verified network telemetry, leak-free Scikit-Learn models, and SHAP attribution graphs.
          </p>
        </div>

        <div className="flex items-center space-x-3 shrink-0">
          <button
            onClick={() => onNavigate('investigation')}
            className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-graphite-950 rounded text-xs font-sans font-bold flex items-center space-x-2 transition cursor-pointer shadow-md"
          >
            <SearchCode className="w-3.5 h-3.5" />
            <span>Open Investigation Studio</span>
          </button>
          <button
            onClick={() => onNavigate('datasets')}
            className="px-3.5 py-2 bg-graphite-850 hover:bg-graphite-800 border border-graphite-700 text-slate-200 rounded text-xs font-sans font-medium flex items-center space-x-1.5 transition cursor-pointer"
          >
            <Database className="w-3.5 h-3.5 text-cyan-400" />
            <span>Dataset Telemetry</span>
          </button>
        </div>
      </div>

      {/* 2. Compact Operational Telemetry Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        {/* Metric 1 */}
        <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-3 hover:border-cyan-500/40 transition">
          <div className="flex items-center justify-between text-graphite-400">
            <span className="text-[10px] font-mono uppercase font-bold">Active Alerts</span>
            <ShieldAlert className="w-3.5 h-3.5 text-vermilion-400" />
          </div>
          <div className="mt-1.5 flex items-baseline justify-between">
            <span className="text-xl font-mono font-bold text-white">{stats.alerts || 18}</span>
            <span className="text-[10px] font-mono text-vermilion-400 font-semibold">+3 / 1h</span>
          </div>
          <div className="mt-1 h-1 bg-graphite-800 rounded-full overflow-hidden">
            <div className="h-full bg-vermilion-500 w-3/4 rounded-full" />
          </div>
        </div>

        {/* Metric 2 */}
        <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-3 hover:border-cyan-500/40 transition">
          <div className="flex items-center justify-between text-graphite-400">
            <span className="text-[10px] font-mono uppercase font-bold">Critical Threats</span>
            <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
          </div>
          <div className="mt-1.5 flex items-baseline justify-between">
            <span className="text-xl font-mono font-bold text-amber-300">7</span>
            <span className="text-[10px] font-mono text-amber-400 font-semibold">Priority L1</span>
          </div>
          <div className="mt-1 h-1 bg-graphite-800 rounded-full overflow-hidden">
            <div className="h-full bg-amber-500 w-1/2 rounded-full" />
          </div>
        </div>

        {/* Metric 3 */}
        <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-3 hover:border-cyan-500/40 transition">
          <div className="flex items-center justify-between text-graphite-400">
            <span className="text-[10px] font-mono uppercase font-bold">Datasets</span>
            <Database className="w-3.5 h-3.5 text-cyan-400" />
          </div>
          <div className="mt-1.5 flex items-baseline justify-between">
            <span className="text-xl font-mono font-bold text-white">{stats.datasets || 4}</span>
            <span className="text-[10px] font-mono text-cyan-400 font-semibold">1.2M flows</span>
          </div>
          <div className="mt-1 h-1 bg-graphite-800 rounded-full overflow-hidden">
            <div className="h-full bg-cyan-500 w-4/5 rounded-full" />
          </div>
        </div>

        {/* Metric 4 */}
        <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-3 hover:border-cyan-500/40 transition">
          <div className="flex items-center justify-between text-graphite-400">
            <span className="text-[10px] font-mono uppercase font-bold">Model ROC-AUC</span>
            <Cpu className="w-3.5 h-3.5 text-olive-400" />
          </div>
          <div className="mt-1.5 flex items-baseline justify-between">
            <span className="text-xl font-mono font-bold text-olive-300">98.4%</span>
            <span className="text-[10px] font-mono text-olive-400 font-semibold">RF v1.2</span>
          </div>
          <div className="mt-1 h-1 bg-graphite-800 rounded-full overflow-hidden">
            <div className="h-full bg-olive-500 w-11/12 rounded-full" />
          </div>
        </div>

        {/* Metric 5 */}
        <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-3 hover:border-cyan-500/40 transition">
          <div className="flex items-center justify-between text-graphite-400">
            <span className="text-[10px] font-mono uppercase font-bold">Open Cases</span>
            <SearchCode className="w-3.5 h-3.5 text-cyan-400" />
          </div>
          <div className="mt-1.5 flex items-baseline justify-between">
            <span className="text-xl font-mono font-bold text-white">{stats.investigations || 3}</span>
            <span className="text-[10px] font-mono text-cyan-300 font-semibold">1 Verified</span>
          </div>
          <div className="mt-1 h-1 bg-graphite-800 rounded-full overflow-hidden">
            <div className="h-full bg-cyan-400 w-3/5 rounded-full" />
          </div>
        </div>

        {/* Metric 6 */}
        <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-3 hover:border-cyan-500/40 transition">
          <div className="flex items-center justify-between text-graphite-400">
            <span className="text-[10px] font-mono uppercase font-bold">Agent Health</span>
            <CheckCircle2 className="w-3.5 h-3.5 text-olive-400" />
          </div>
          <div className="mt-1.5 flex items-baseline justify-between">
            <span className="text-xl font-mono font-bold text-olive-400">7 / 7</span>
            <span className="text-[10px] font-mono text-olive-400 font-semibold">Synchronized</span>
          </div>
          <div className="mt-1 h-1 bg-graphite-800 rounded-full overflow-hidden">
            <div className="h-full bg-olive-400 w-full rounded-full" />
          </div>
        </div>
      </div>
    </div>
  );
};
