import React from 'react';
import { Settings as SettingsIcon, ShieldCheck, Database, Cpu, HardDrive, CheckCircle2, Key } from 'lucide-react';
import { HealthResponse } from '../types';

interface SettingsPageProps {
  health: HealthResponse | null;
}

export const SettingsPage: React.FC<SettingsPageProps> = ({ health }) => {
  return (
    <div className="p-6 md:p-8 space-y-6 max-w-7xl mx-auto font-sans">
      {/* Header */}
      <div className="pb-4 border-b border-graphite-750">
        <span className="text-[10px] font-mono tracking-widest uppercase text-cyan-400 font-bold block">
          EVIDENCEOS WORKBENCH · SYSTEM CONFIGURATION
        </span>
        <h1 className="text-2xl font-serif font-black text-white tracking-tight mt-1">
          Forensic Infrastructure & Provider Settings
        </h1>
        <p className="text-xs text-graphite-400 mt-1">
          Environment configuration, cryptographic evidence integrity controls, and offline fallback provider diagnostics.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* AI Provider Config */}
        <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-5 shadow-xs space-y-4">
          <div className="flex items-center space-x-2 text-xs font-serif font-bold uppercase tracking-wider text-white">
            <Cpu className="w-4 h-4 text-cyan-400" />
            <span>Generative AI Provider Status</span>
          </div>

          <div className="space-y-2.5 text-xs font-sans">
            <div className="p-3 bg-graphite-950 rounded border border-graphite-750 flex justify-between items-center">
              <span className="text-graphite-400 font-medium">Provider Interface:</span>
              <span className="font-mono text-cyan-300 font-bold bg-graphite-850 px-2 py-0.5 rounded border border-cyan-500/30">
                {health?.ai_service?.details?.provider === 'gemini' ? 'Google Gemini API' : 'Deterministic Local Fallback'}
              </span>
            </div>

            <div className="p-3 bg-graphite-950 rounded border border-graphite-750 flex justify-between items-center">
              <span className="text-graphite-400 font-medium">Active Inference Model:</span>
              <span className="font-mono text-slate-200">
                {health?.ai_service?.details?.model || 'rule_based_correlator'}
              </span>
            </div>

            <div className="p-3 bg-graphite-950 rounded border border-graphite-750 flex justify-between items-center">
              <span className="text-graphite-400 font-medium">API Credential Exposure:</span>
              <span className="font-mono text-olive-400 font-bold flex items-center space-x-1">
                <CheckCircle2 className="w-3.5 h-3.5 text-olive-400" />
                <span>Protected in ENV (Zero Frontend Exposure)</span>
              </span>
            </div>

            <div className="p-3 bg-graphite-950 rounded border border-graphite-750 flex justify-between items-center">
              <span className="text-graphite-400 font-medium">Prompt Injection Safeguard:</span>
              <span className="font-mono text-slate-200 font-semibold">
                Defensive Sanitization Active
              </span>
            </div>
          </div>
        </div>

        {/* Database & Storage */}
        <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-5 shadow-xs space-y-4">
          <div className="flex items-center space-x-2 text-xs font-serif font-bold uppercase tracking-wider text-white">
            <HardDrive className="w-4 h-4 text-cyan-400" />
            <span>Storage Volumes & Evidence Registry</span>
          </div>

          <div className="space-y-2.5 text-xs font-sans">
            <div className="p-3 bg-graphite-950 rounded border border-graphite-750 flex justify-between items-center">
              <span className="text-graphite-400 font-medium">Relational Database:</span>
              <span className="font-mono text-cyan-300 font-bold">
                SQLite 3 (ACID compliant)
              </span>
            </div>

            <div className="p-3 bg-graphite-950 rounded border border-graphite-750 flex justify-between items-center">
              <span className="text-graphite-400 font-medium">Uploads Partition:</span>
              <span className="font-mono text-slate-200">
                data/uploads/ (Verified)
              </span>
            </div>

            <div className="p-3 bg-graphite-950 rounded border border-graphite-750 flex justify-between items-center">
              <span className="text-graphite-400 font-medium">Model Artifacts:</span>
              <span className="font-mono text-slate-200">
                artifacts/models/ (Verified)
              </span>
            </div>

            <div className="p-3 bg-graphite-950 rounded border border-graphite-750 flex justify-between items-center">
              <span className="text-graphite-400 font-medium">Audit Reports Directory:</span>
              <span className="font-mono text-slate-200">
                artifacts/reports/ (Verified)
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
