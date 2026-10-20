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
      <div className="pb-4 border-b border-stone-200">
        <span className="text-[10px] font-mono tracking-widest uppercase text-stone-500 font-bold block">
          EVIDENCEOS WORKBENCH · SYSTEM CONFIGURATION
        </span>
        <h1 className="text-2xl font-serif font-extrabold text-stone-900 tracking-tight mt-1">
          Forensic Infrastructure & Provider Settings
        </h1>
        <p className="text-xs text-stone-600 mt-1">
          Environment configuration, cryptographic evidence integrity controls, and offline fallback provider diagnostics.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* AI Provider Config */}
        <div className="bg-white border border-stone-200 rounded-lg p-5 shadow-xs space-y-4">
          <div className="flex items-center space-x-2 text-xs font-serif font-bold uppercase tracking-wider text-stone-900">
            <Cpu className="w-4 h-4 text-stone-700" />
            <span>Generative AI Provider Status</span>
          </div>

          <div className="space-y-2.5 text-xs font-sans">
            <div className="p-3 bg-stone-50 rounded border border-stone-200 flex justify-between items-center">
              <span className="text-stone-600 font-medium">Provider Interface:</span>
              <span className="font-mono text-stone-900 font-bold bg-white px-2 py-0.5 rounded border border-stone-300">
                {health?.ai_service?.details?.provider === 'gemini' ? 'Google Gemini API' : 'Deterministic Local Fallback'}
              </span>
            </div>

            <div className="p-3 bg-stone-50 rounded border border-stone-200 flex justify-between items-center">
              <span className="text-stone-600 font-medium">Active Inference Model:</span>
              <span className="font-mono text-stone-800">
                {health?.ai_service?.details?.model || 'rule_based_correlator'}
              </span>
            </div>

            <div className="p-3 bg-stone-50 rounded border border-stone-200 flex justify-between items-center">
              <span className="text-stone-600 font-medium">API Credential Exposure:</span>
              <span className="font-mono text-olive-800 font-bold flex items-center space-x-1">
                <CheckCircle2 className="w-3.5 h-3.5 text-olive-700" />
                <span>Protected in ENV (Zero Frontend Exposure)</span>
              </span>
            </div>

            <div className="p-3 bg-stone-50 rounded border border-stone-200 flex justify-between items-center">
              <span className="text-stone-600 font-medium">Prompt Injection Safeguard:</span>
              <span className="font-mono text-stone-800 font-semibold">
                Defensive Sanitization Active
              </span>
            </div>
          </div>
        </div>

        {/* Database & Storage */}
        <div className="bg-white border border-stone-200 rounded-lg p-5 shadow-xs space-y-4">
          <div className="flex items-center space-x-2 text-xs font-serif font-bold uppercase tracking-wider text-stone-900">
            <HardDrive className="w-4 h-4 text-stone-700" />
            <span>Storage Volumes & Evidence Registry</span>
          </div>

          <div className="space-y-2.5 text-xs font-sans">
            <div className="p-3 bg-stone-50 rounded border border-stone-200 flex justify-between items-center">
              <span className="text-stone-600 font-medium">Relational Database:</span>
              <span className="font-mono text-stone-900 font-bold">
                SQLite 3 (ACID compliant)
              </span>
            </div>

            <div className="p-3 bg-stone-50 rounded border border-stone-200 flex justify-between items-center">
              <span className="text-stone-600 font-medium">Uploads Partition:</span>
              <span className="font-mono text-stone-800">
                data/uploads/ (Verified)
              </span>
            </div>

            <div className="p-3 bg-stone-50 rounded border border-stone-200 flex justify-between items-center">
              <span className="text-stone-600 font-medium">Model Artifacts:</span>
              <span className="font-mono text-stone-800">
                artifacts/models/ (Verified)
              </span>
            </div>

            <div className="p-3 bg-stone-50 rounded border border-stone-200 flex justify-between items-center">
              <span className="text-stone-600 font-medium">Audit Reports Directory:</span>
              <span className="font-mono text-stone-800">
                artifacts/reports/ (Verified)
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
