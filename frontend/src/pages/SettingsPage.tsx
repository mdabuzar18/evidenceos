import React from 'react';
import { Settings as SettingsIcon, Cpu, HardDrive } from 'lucide-react';
import { HealthResponse } from '../types';

interface SettingsPageProps {
  health: HealthResponse | null;
}

export const SettingsPage: React.FC<SettingsPageProps> = ({ health }) => {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-base font-bold text-white uppercase tracking-wider flex items-center space-x-2">
          <SettingsIcon className="w-5 h-5 text-teal-400 drop-shadow-[0_0_8px_rgba(20,184,166,0.8)]" />
          <span>System Settings & Operational Health</span>
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Backend configuration, AI provider security status, and storage settings.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* AI Provider Config */}
        <div className="p-6 rounded-2xl glass-card space-y-4">
          <div className="flex items-center space-x-2.5 text-xs font-bold uppercase tracking-wider text-white">
            <Cpu className="w-4 h-4 text-teal-400" />
            <span>AI Provider Configuration</span>
          </div>
          <div className="space-y-3 text-xs">
            <div className="flex justify-between p-3 rounded-xl glass-surface">
              <span className="text-slate-400">Active Provider</span>
              <span className="font-mono text-teal-300 font-semibold drop-shadow-[0_0_6px_rgba(45,212,191,0.4)]">
                {health?.ai_service?.details?.provider === 'gemini' ? 'Google Gemini API' : 'Deterministic Local Fallback'}
              </span>
            </div>
            <div className="flex justify-between p-3 rounded-xl glass-surface">
              <span className="text-slate-400">Model Version</span>
              <span className="font-mono text-slate-200">
                {health?.ai_service?.details?.model || 'rule_based_correlator'}
              </span>
            </div>
            <div className="flex justify-between p-3 rounded-xl glass-surface">
              <span className="text-slate-400">API Key Storage</span>
              <span className="font-mono text-emerald-400">
                Environment Variable (Protected)
              </span>
            </div>
          </div>
        </div>

        {/* Database & Storage */}
        <div className="p-6 rounded-2xl glass-card space-y-4">
          <div className="flex items-center space-x-2.5 text-xs font-bold uppercase tracking-wider text-white">
            <HardDrive className="w-4 h-4 text-blue-400" />
            <span>Storage & File System</span>
          </div>
          <div className="space-y-3 text-xs">
            <div className="flex justify-between p-3 rounded-xl glass-surface">
              <span className="text-slate-400">Database Engine</span>
              <span className="font-mono text-slate-200">SQLite 3 (ACID compliant)</span>
            </div>
            <div className="flex justify-between p-3 rounded-xl glass-surface">
              <span className="text-slate-400">Uploads Partition</span>
              <span className="font-mono text-emerald-400">data/uploads (Active)</span>
            </div>
            <div className="flex justify-between p-3 rounded-xl glass-surface">
              <span className="text-slate-400">Model Artifacts</span>
              <span className="font-mono text-emerald-400">artifacts/models (Active)</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
