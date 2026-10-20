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
  Sparkles,
} from 'lucide-react';
import { HealthResponse } from '../types';
import { SeverityBadge } from '../components/common/SeverityBadge';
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

  return (
    <div className="space-y-6">
      {/* Top Banner / Welcome with Liquid Glass Reflection */}
      <div className="relative overflow-hidden p-6 md:p-8 rounded-2xl glass-card border border-white/10 shadow-[0_8px_32px_0_rgba(0,0,0,0.37)] flex flex-col md:flex-row md:items-center justify-between gap-6">
        {/* Specular light streak overlay */}
        <div className="absolute -top-24 -left-24 w-96 h-96 bg-teal-500/10 rounded-full blur-3xl pointer-events-none" />
        <div className="absolute -bottom-24 -right-24 w-96 h-96 bg-blue-500/10 rounded-full blur-3xl pointer-events-none" />

        <div className="relative z-10 space-y-1.5">
          <div className="flex items-center space-x-2.5">
            <span className="relative flex h-3 w-3">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-teal-400 opacity-75" />
              <span className="relative inline-flex rounded-full h-3 w-3 bg-teal-400 drop-shadow-[0_0_8px_rgba(20,184,166,0.8)]" />
            </span>
            <h2 className="text-xl font-extrabold tracking-wide text-transparent bg-clip-text bg-gradient-to-r from-white via-slate-100 to-teal-200">
              SECURITY OPERATIONS CENTER
            </h2>
            <span className="text-[10px] uppercase font-mono tracking-widest px-2.5 py-0.5 rounded-full bg-teal-400/15 border border-teal-400/30 text-teal-300">
              Live Monitor
            </span>
          </div>
          <p className="text-xs text-slate-300/80 max-w-2xl leading-relaxed">
            Multi-Agent Generative AI Framework for explainable intrusion detection, autonomous evidence correlation, and verification.
          </p>
        </div>

        <div className="relative z-10 flex items-center space-x-3 shrink-0">
          <button
            onClick={() => onNavigate('datasets')}
            className="px-4 py-2.5 rounded-xl glass-button-teal text-teal-200 text-xs font-semibold flex items-center space-x-2 transition cursor-pointer"
          >
            <Database className="w-4 h-4 drop-shadow-[0_0_4px_rgba(20,184,166,0.5)]" />
            <span>Upload Dataset</span>
          </button>
          <button
            onClick={() => onNavigate('alerts')}
            className="px-4 py-2.5 rounded-xl glass-button-blue text-blue-200 text-xs font-semibold flex items-center space-x-2 transition cursor-pointer"
          >
            <ShieldAlert className="w-4 h-4 drop-shadow-[0_0_4px_rgba(59,130,246,0.5)]" />
            <span>View Alerts</span>
          </button>
        </div>
      </div>

      {/* Primary KPI Metrics: Glowing Liquid Glass Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-5 rounded-2xl glass-card glass-card-hover group">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">Total Alerts</span>
            <div className="p-2 rounded-xl bg-blue-500/15 border border-blue-400/30 text-blue-400 group-hover:scale-110 transition duration-300 shadow-[0_0_15px_rgba(59,130,246,0.3)]">
              <ShieldAlert className="w-4 h-4 drop-shadow-[0_0_6px_rgba(59,130,246,0.8)]" />
            </div>
          </div>
          <div className="mt-4 flex items-baseline justify-between">
            <span className="text-3xl font-extrabold font-mono text-white tracking-tight drop-shadow-[0_0_12px_rgba(255,255,255,0.2)]">
              {stats.alerts}
            </span>
            <span className="text-xs text-slate-400 font-mono">Live Ingested</span>
          </div>
          <div className="mt-4 flex items-center space-x-2 pt-3 border-t border-white/5 text-[11px]">
            <SeverityBadge severity="critical" />
            <SeverityBadge severity="high" />
          </div>
        </div>

        <div className="p-5 rounded-2xl glass-card glass-card-hover group">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">Datasets Loaded</span>
            <div className="p-2 rounded-xl bg-teal-500/15 border border-teal-400/30 text-teal-400 group-hover:scale-110 transition duration-300 shadow-[0_0_15px_rgba(20,184,166,0.3)]">
              <Database className="w-4 h-4 drop-shadow-[0_0_6px_rgba(20,184,166,0.8)]" />
            </div>
          </div>
          <div className="mt-4 flex items-baseline justify-between">
            <span className="text-3xl font-extrabold font-mono text-white tracking-tight drop-shadow-[0_0_12px_rgba(255,255,255,0.2)]">
              {stats.datasets}
            </span>
            <span className="text-xs text-slate-400 font-mono">Partitions</span>
          </div>
          <div className="mt-4 pt-3 border-t border-white/5 text-[11px] flex items-center justify-between">
            <span className="text-slate-400">Storage: {health?.storage?.status || 'Active'}</span>
            <button
              onClick={() => onNavigate('datasets')}
              className="text-teal-300 hover:text-teal-200 font-semibold flex items-center transition"
            >
              Manage <ArrowUpRight className="w-3 h-3 ml-0.5" />
            </button>
          </div>
        </div>

        <div className="p-5 rounded-2xl glass-card glass-card-hover group">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">Trained Models</span>
            <div className="p-2 rounded-xl bg-purple-500/15 border border-purple-400/30 text-purple-400 group-hover:scale-110 transition duration-300 shadow-[0_0_15px_rgba(168,85,247,0.3)]">
              <BrainCircuit className="w-4 h-4 drop-shadow-[0_0_6px_rgba(168,85,247,0.8)]" />
            </div>
          </div>
          <div className="mt-4 flex items-baseline justify-between">
            <span className="text-3xl font-extrabold font-mono text-white tracking-tight drop-shadow-[0_0_12px_rgba(255,255,255,0.2)]">
              {stats.models}
            </span>
            <span className="text-xs text-slate-400 font-mono">Classifiers</span>
          </div>
          <div className="mt-4 pt-3 border-t border-white/5 text-[11px] flex items-center justify-between">
            <span className="text-slate-400">Held-Out Eval</span>
            <button
              onClick={() => onNavigate('models')}
              className="text-purple-300 hover:text-purple-200 font-semibold flex items-center transition"
            >
              Train <ArrowUpRight className="w-3 h-3 ml-0.5" />
            </button>
          </div>
        </div>

        <div className="p-5 rounded-2xl glass-card glass-card-hover group">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">Investigations</span>
            <div className="p-2 rounded-xl bg-amber-500/15 border border-amber-400/30 text-amber-400 group-hover:scale-110 transition duration-300 shadow-[0_0_15px_rgba(245,158,11,0.3)]">
              <SearchCode className="w-4 h-4 drop-shadow-[0_0_6px_rgba(245,158,11,0.8)]" />
            </div>
          </div>
          <div className="mt-4 flex items-baseline justify-between">
            <span className="text-3xl font-extrabold font-mono text-white tracking-tight drop-shadow-[0_0_12px_rgba(255,255,255,0.2)]">
              {stats.investigations}
            </span>
            <span className="text-xs text-slate-400 font-mono">Verified Cases</span>
          </div>
          <div className="mt-4 pt-3 border-t border-white/5 text-[11px] flex items-center justify-between">
            <span className="text-slate-400">7 Multi-Agents</span>
            <button
              onClick={() => onNavigate('investigation')}
              className="text-amber-300 hover:text-amber-200 font-semibold flex items-center transition"
            >
              Studio <ArrowUpRight className="w-3 h-3 ml-0.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Grid: Architecture & Readiness + Pipeline Status */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column (2 spans): System Readiness & Pipeline */}
        <div className="lg:col-span-2 space-y-6">
          {/* Framework Workflow Overview in Glass Panel */}
          <div className="p-6 rounded-2xl glass-card space-y-4">
            <div className="flex items-center space-x-2.5">
              <div className="p-1.5 rounded-lg bg-teal-500/15 border border-teal-400/30 text-teal-400">
                <Layers className="w-4 h-4" />
              </div>
              <h3 className="text-xs font-bold text-white uppercase tracking-wider">
                Multi-Agent Investigation Architecture
              </h3>
            </div>
            <p className="text-xs text-slate-300/80 leading-relaxed">
              End-to-end evidence-based lifecycle: from raw network record detection to verified incident reporting.
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5 pt-2">
              <div className="p-4 rounded-xl glass-surface space-y-1.5 hover:border-teal-500/30 transition">
                <div className="flex items-center space-x-2 text-teal-300 font-semibold text-xs">
                  <span>1. Detection & Evidence</span>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Trained ML models detect anomalies and bind immutable evidence references (<span className="text-teal-300 font-mono">EVD-UID</span>).
                </p>
              </div>

              <div className="p-4 rounded-xl glass-surface space-y-1.5 hover:border-blue-500/30 transition">
                <div className="flex items-center space-x-2 text-blue-300 font-semibold text-xs">
                  <span>2. Multi-Agent Analysis</span>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Data, Network, and Log agents cross-examine telemetry, correlate authentication logs, and compute SHAP feature weights.
                </p>
              </div>

              <div className="p-4 rounded-xl glass-surface space-y-1.5 hover:border-amber-500/30 transition">
                <div className="flex items-center space-x-2 text-amber-300 font-semibold text-xs">
                  <span>3. Verification & Report</span>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Verification agent challenges unsupported claims, flags contradictions, and compiles audit-ready reports.
                </p>
              </div>
            </div>
          </div>

          {/* Subsystem Readiness Checklist in Glass Panel */}
          <div className="p-6 rounded-2xl glass-card space-y-4">
            <div className="flex items-center space-x-2.5">
              <div className="p-1.5 rounded-lg bg-blue-500/15 border border-blue-400/30 text-blue-400">
                <Server className="w-4 h-4" />
              </div>
              <h3 className="text-xs font-bold text-white uppercase tracking-wider">
                Subsystem Connectivity & Health
              </h3>
            </div>

            <div className="space-y-2.5 text-xs">
              <div className="flex items-center justify-between p-3.5 rounded-xl glass-surface">
                <div className="flex items-center space-x-3">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 drop-shadow-[0_0_6px_rgba(52,211,153,0.8)]" />
                  <div>
                    <p className="font-semibold text-slate-200">Relational Storage & Schema</p>
                    <p className="text-[11px] text-slate-400">{health?.database?.message}</p>
                  </div>
                </div>
                <span className="font-mono text-[10px] text-emerald-300 font-bold px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 shadow-[0_0_10px_rgba(16,185,129,0.2)]">
                  READY
                </span>
              </div>

              <div className="flex items-center justify-between p-3.5 rounded-xl glass-surface">
                <div className="flex items-center space-x-3">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 drop-shadow-[0_0_6px_rgba(52,211,153,0.8)]" />
                  <div>
                    <p className="font-semibold text-slate-200">Storage Volumes (Uploads & Artifacts)</p>
                    <p className="text-[11px] text-slate-400">{health?.storage?.message}</p>
                  </div>
                </div>
                <span className="font-mono text-[10px] text-emerald-300 font-bold px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 shadow-[0_0_10px_rgba(16,185,129,0.2)]">
                  READY
                </span>
              </div>

              <div className="flex items-center justify-between p-3.5 rounded-xl glass-surface">
                <div className="flex items-center space-x-3">
                  <CheckCircle2 className="w-4 h-4 text-teal-400 drop-shadow-[0_0_6px_rgba(45,212,191,0.8)]" />
                  <div>
                    <p className="font-semibold text-slate-200">Generative AI Provider Interface</p>
                    <p className="text-[11px] text-slate-400">{health?.ai_service?.message}</p>
                  </div>
                </div>
                <span className="font-mono text-[10px] text-teal-300 font-bold px-2.5 py-1 rounded-full bg-teal-500/15 border border-teal-500/30 shadow-[0_0_10px_rgba(20,184,166,0.2)]">
                  {health?.ai_service?.details?.provider === 'gemini' ? 'GEMINI API' : 'LOCAL DET'}
                </span>
              </div>
            </div>
          </div>
        </div>

        {/* Right Column: Quick SOC Actions & Getting Started */}
        <div className="space-y-6">
          <div className="p-6 rounded-2xl glass-card space-y-4">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider flex items-center space-x-2">
              <Sparkles className="w-4 h-4 text-teal-300" />
              <span>Project Walkthrough Guide</span>
            </h3>
            <p className="text-xs text-slate-400">
              Final Year MCA Project Evaluation Steps:
            </p>

            <ol className="space-y-3.5 text-xs pt-1">
              <li className="flex items-start space-x-3">
                <span className="w-6 h-6 rounded-lg glass-surface flex items-center justify-center font-mono text-[11px] font-bold text-teal-300 shrink-0 border border-teal-400/30 shadow-sm">
                  1
                </span>
                <div>
                  <p className="font-semibold text-slate-200">Upload Dataset</p>
                  <p className="text-[11px] text-slate-400">
                    Upload CICIDS2017 or UNSW-NB15 CSV or load bundled samples.
                  </p>
                </div>
              </li>

              <li className="flex items-start space-x-3">
                <span className="w-6 h-6 rounded-lg glass-surface flex items-center justify-center font-mono text-[11px] font-bold text-teal-300 shrink-0 border border-teal-400/30 shadow-sm">
                  2
                </span>
                <div>
                  <p className="font-semibold text-slate-200">Train Intrusion Classifier</p>
                  <p className="text-[11px] text-slate-400">
                    Fit model with target leakage prevention and view held-out metrics.
                  </p>
                </div>
              </li>

              <li className="flex items-start space-x-3">
                <span className="w-6 h-6 rounded-lg glass-surface flex items-center justify-center font-mono text-[11px] font-bold text-teal-300 shrink-0 border border-teal-400/30 shadow-sm">
                  3
                </span>
                <div>
                  <p className="font-semibold text-slate-200">Inspect Suspicious Alert</p>
                  <p className="text-[11px] text-slate-400">
                    Triage prediction confidence and trigger multi-agent investigation.
                  </p>
                </div>
              </li>

              <li className="flex items-start space-x-3">
                <span className="w-6 h-6 rounded-lg glass-surface flex items-center justify-center font-mono text-[11px] font-bold text-teal-300 shrink-0 border border-teal-400/30 shadow-sm">
                  4
                </span>
                <div>
                  <p className="font-semibold text-slate-200">Verify Evidence & Report</p>
                  <p className="text-[11px] text-slate-400">
                    Verify supporting evidence IDs and export PDF/JSON report.
                  </p>
                </div>
              </li>
            </ol>
          </div>

          <div className="p-5 rounded-2xl glass-surface border border-amber-500/30 text-xs text-amber-200/90 shadow-[0_0_20px_rgba(245,158,11,0.1)]">
            <div className="flex items-center space-x-2 font-bold text-amber-300">
              <AlertTriangle className="w-4 h-4 drop-shadow-[0_0_6px_rgba(245,158,11,0.8)]" />
              <span>Scientific Rigor Notice</span>
            </div>
            <p className="text-[11px] text-amber-200/70 mt-2 leading-relaxed">
              Every investigation finding strictly references immutable evidence UIDs. Interpretations are never disguised as proven facts.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
