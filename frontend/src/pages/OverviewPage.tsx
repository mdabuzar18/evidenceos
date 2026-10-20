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
      {/* Top Banner / Welcome */}
      <div className="p-6 rounded-xl bg-gradient-to-r from-soc-card via-soc-card to-soc-surface border border-soc-border flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-ping" />
            <h2 className="text-lg font-bold text-soc-textPrimary tracking-wide">
              SECURITY OPERATIONS CENTER (SOC)
            </h2>
          </div>
          <p className="text-xs text-soc-textSecondary mt-1">
            Explainable AI-driven intrusion detection, live correlation, and multi-agent evidence verification.
          </p>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={() => onNavigate('datasets')}
            className="px-3.5 py-2 rounded-lg bg-soc-accentTeal/10 hover:bg-soc-accentTeal/20 border border-soc-accentTeal/30 text-soc-accentTeal text-xs font-semibold flex items-center space-x-2 transition"
          >
            <Database className="w-4 h-4" />
            <span>Upload Dataset</span>
          </button>
          <button
            onClick={() => onNavigate('alerts')}
            className="px-3.5 py-2 rounded-lg bg-soc-accentBlue/10 hover:bg-soc-accentBlue/20 border border-soc-accentBlue/30 text-soc-accentBlue text-xs font-semibold flex items-center space-x-2 transition"
          >
            <ShieldAlert className="w-4 h-4" />
            <span>View Alerts</span>
          </button>
        </div>
      </div>

      {/* Primary KPI Metrics */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-5 rounded-xl bg-soc-card border border-soc-border hover:border-soc-borderHighlight transition">
          <div className="flex items-center justify-between text-soc-textSecondary">
            <span className="text-xs font-medium uppercase tracking-wider">Total Alerts</span>
            <ShieldAlert className="w-4 h-4 text-soc-accentBlue" />
          </div>
          <div className="mt-3 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono text-soc-textPrimary">{stats.alerts}</span>
            <span className="text-xs text-soc-textMuted">Live ingested</span>
          </div>
          <div className="mt-3 flex items-center space-x-2 text-[11px] text-soc-textSecondary">
            <SeverityBadge severity="critical" />
            <SeverityBadge severity="high" />
          </div>
        </div>

        <div className="p-5 rounded-xl bg-soc-card border border-soc-border hover:border-soc-borderHighlight transition">
          <div className="flex items-center justify-between text-soc-textSecondary">
            <span className="text-xs font-medium uppercase tracking-wider">Datasets Loaded</span>
            <Database className="w-4 h-4 text-soc-accentTeal" />
          </div>
          <div className="mt-3 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono text-soc-textPrimary">{stats.datasets}</span>
            <span className="text-xs text-soc-textMuted">CSV partitions</span>
          </div>
          <div className="mt-3 text-[11px] text-soc-textMuted flex items-center justify-between">
            <span>Storage: {health?.storage?.status || 'Active'}</span>
            <button
              onClick={() => onNavigate('datasets')}
              className="text-soc-accentTeal hover:underline flex items-center"
            >
              Manage <ArrowUpRight className="w-3 h-3 ml-0.5" />
            </button>
          </div>
        </div>

        <div className="p-5 rounded-xl bg-soc-card border border-soc-border hover:border-soc-borderHighlight transition">
          <div className="flex items-center justify-between text-soc-textSecondary">
            <span className="text-xs font-medium uppercase tracking-wider">Trained Models</span>
            <BrainCircuit className="w-4 h-4 text-purple-400" />
          </div>
          <div className="mt-3 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono text-soc-textPrimary">{stats.models}</span>
            <span className="text-xs text-soc-textMuted">Scikit-learn / RF</span>
          </div>
          <div className="mt-3 text-[11px] text-soc-textMuted flex items-center justify-between">
            <span>Held-out evaluation</span>
            <button
              onClick={() => onNavigate('models')}
              className="text-purple-400 hover:underline flex items-center"
            >
              Train <ArrowUpRight className="w-3 h-3 ml-0.5" />
            </button>
          </div>
        </div>

        <div className="p-5 rounded-xl bg-soc-card border border-soc-border hover:border-soc-borderHighlight transition">
          <div className="flex items-center justify-between text-soc-textSecondary">
            <span className="text-xs font-medium uppercase tracking-wider">Investigations</span>
            <SearchCode className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-3 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono text-soc-textPrimary">{stats.investigations}</span>
            <span className="text-xs text-soc-textMuted">Multi-agent verified</span>
          </div>
          <div className="mt-3 text-[11px] text-soc-textMuted flex items-center justify-between">
            <span>7 Specialized Agents</span>
            <button
              onClick={() => onNavigate('investigation')}
              className="text-amber-400 hover:underline flex items-center"
            >
              Workspace <ArrowUpRight className="w-3 h-3 ml-0.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Grid: Architecture & Readiness + Pipeline Status */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column (2 spans): System Readiness & Pipeline */}
        <div className="lg:col-span-2 space-y-6">
          {/* Framework Workflow Overview */}
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border">
            <h3 className="text-sm font-semibold text-soc-textPrimary uppercase tracking-wider flex items-center space-x-2">
              <Layers className="w-4 h-4 text-soc-accentTeal" />
              <span>Multi-Agent Investigation Architecture</span>
            </h3>
            <p className="text-xs text-soc-textSecondary mt-1">
              End-to-end evidence-based lifecycle: from raw network record detection to verified incident reporting.
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mt-4">
              <div className="p-3.5 rounded-lg bg-soc-surface border border-soc-border">
                <div className="flex items-center space-x-2 text-soc-accentTeal font-semibold text-xs">
                  <span>1. Detection & Evidence</span>
                </div>
                <p className="text-[11px] text-soc-textSecondary mt-1.5 leading-relaxed">
                  Trained ML classifiers detect suspicious flow signatures and register immutable evidence references (EVD-UIDs).
                </p>
              </div>

              <div className="p-3.5 rounded-lg bg-soc-surface border border-soc-border">
                <div className="flex items-center space-x-2 text-soc-accentBlue font-semibold text-xs">
                  <span>2. Multi-Agent Analysis</span>
                </div>
                <p className="text-[11px] text-soc-textSecondary mt-1.5 leading-relaxed">
                  Data, Network, and Log agents cross-examine flow parameters, correlate auth events, and compute SHAP explanations.
                </p>
              </div>

              <div className="p-3.5 rounded-lg bg-soc-surface border border-soc-border">
                <div className="flex items-center space-x-2 text-amber-400 font-semibold text-xs">
                  <span>3. Verification & Report</span>
                </div>
                <p className="text-[11px] text-soc-textSecondary mt-1.5 leading-relaxed">
                  Verification Agent challenges ungrounded claims, checks contradictions, and outputs evidence-linked reports.
                </p>
              </div>
            </div>
          </div>

          {/* Subsystem Readiness Checklist */}
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border">
            <h3 className="text-sm font-semibold text-soc-textPrimary uppercase tracking-wider flex items-center space-x-2">
              <Server className="w-4 h-4 text-soc-accentBlue" />
              <span>Subsystem Connectivity & Health</span>
            </h3>

            <div className="mt-4 space-y-2 text-xs">
              <div className="flex items-center justify-between p-3 rounded-lg bg-soc-surface border border-soc-border">
                <div className="flex items-center space-x-3">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <div>
                    <p className="font-medium text-soc-textPrimary">Relational Storage & Schema</p>
                    <p className="text-[11px] text-soc-textSecondary">{health?.database?.message}</p>
                  </div>
                </div>
                <span className="font-mono text-[11px] text-emerald-400 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30">
                  READY
                </span>
              </div>

              <div className="flex items-center justify-between p-3 rounded-lg bg-soc-surface border border-soc-border">
                <div className="flex items-center space-x-3">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <div>
                    <p className="font-medium text-soc-textPrimary">Storage Volumes (Uploads & Artifacts)</p>
                    <p className="text-[11px] text-soc-textSecondary">{health?.storage?.message}</p>
                  </div>
                </div>
                <span className="font-mono text-[11px] text-emerald-400 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30">
                  READY
                </span>
              </div>

              <div className="flex items-center justify-between p-3 rounded-lg bg-soc-surface border border-soc-border">
                <div className="flex items-center space-x-3">
                  <CheckCircle2 className="w-4 h-4 text-soc-accentTeal" />
                  <div>
                    <p className="font-medium text-soc-textPrimary">Generative AI Provider Interface</p>
                    <p className="text-[11px] text-soc-textSecondary">{health?.ai_service?.message}</p>
                  </div>
                </div>
                <span className="font-mono text-[11px] text-soc-accentTeal px-2 py-0.5 rounded bg-soc-accentTeal/10 border border-soc-accentTeal/30">
                  {health?.ai_service?.details?.provider === 'gemini' ? 'GEMINI API' : 'LOCAL DET'}
                </span>
              </div>
            </div>
          </div>
        </div>

        {/* Right Column: Quick SOC Actions & Getting Started */}
        <div className="space-y-6">
          <div className="p-5 rounded-xl bg-soc-card border border-soc-border">
            <h3 className="text-sm font-semibold text-soc-textPrimary uppercase tracking-wider">
              Quick SOC Workflow
            </h3>
            <p className="text-xs text-soc-textSecondary mt-1">
              Final Year MCA Project Evaluation Walkthrough:
            </p>

            <ol className="mt-4 space-y-3 text-xs">
              <li className="flex items-start space-x-2.5">
                <span className="w-5 h-5 rounded-full bg-soc-surface border border-soc-border flex items-center justify-center font-mono text-[10px] text-soc-accentTeal shrink-0">
                  1
                </span>
                <div>
                  <p className="font-medium text-soc-textPrimary">Upload Dataset</p>
                  <p className="text-[11px] text-soc-textSecondary">
                    Upload CICIDS2017 or UNSW-NB15 CSV or load bundled synthetic samples.
                  </p>
                </div>
              </li>

              <li className="flex items-start space-x-2.5">
                <span className="w-5 h-5 rounded-full bg-soc-surface border border-soc-border flex items-center justify-center font-mono text-[10px] text-soc-accentTeal shrink-0">
                  2
                </span>
                <div>
                  <p className="font-medium text-soc-textPrimary">Train Intrusion Classifier</p>
                  <p className="text-[11px] text-soc-textSecondary">
                    Fit model with target leakage prevention and view held-out confusion matrix.
                  </p>
                </div>
              </li>

              <li className="flex items-start space-x-2.5">
                <span className="w-5 h-5 rounded-full bg-soc-surface border border-soc-border flex items-center justify-center font-mono text-[10px] text-soc-accentTeal shrink-0">
                  3
                </span>
                <div>
                  <p className="font-medium text-soc-textPrimary">Inspect Suspicious Alert</p>
                  <p className="text-[11px] text-soc-textSecondary">
                    Evaluate prediction confidence and trigger multi-agent investigation.
                  </p>
                </div>
              </li>

              <li className="flex items-start space-x-2.5">
                <span className="w-5 h-5 rounded-full bg-soc-surface border border-soc-border flex items-center justify-center font-mono text-[10px] text-soc-accentTeal shrink-0">
                  4
                </span>
                <div>
                  <p className="font-medium text-soc-textPrimary">Verify Evidence & Report</p>
                  <p className="text-[11px] text-soc-textSecondary">
                    Inspect agent findings, verify supporting evidence IDs, and export PDF/JSON.
                  </p>
                </div>
              </li>
            </ol>
          </div>

          <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/20 text-xs text-amber-300">
            <div className="flex items-center space-x-2 font-semibold">
              <AlertTriangle className="w-4 h-4 text-amber-400" />
              <span>Scientific Rigor Notice</span>
            </div>
            <p className="text-[11px] text-amber-200/80 mt-1 leading-relaxed">
              Every investigation finding strictly references immutable evidence UIDs. Interpretations are never disguised as proven facts.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
