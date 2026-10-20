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
        <h2 className="text-base font-bold text-soc-textPrimary uppercase tracking-wider flex items-center space-x-2">
          <SettingsIcon className="w-5 h-5 text-soc-accentTeal" />
          <span>System Settings & Operational Health</span>
        </h2>
        <p className="text-xs text-soc-textSecondary mt-0.5">
          Backend configuration, AI provider security status, and storage settings.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* AI Provider Config */}
        <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
          <div className="flex items-center space-x-2.5 text-xs font-semibold uppercase tracking-wider text-soc-textPrimary">
            <Cpu className="w-4 h-4 text-soc-accentTeal" />
            <span>AI Provider Configuration</span>
          </div>
          <div className="space-y-3 text-xs">
            <div className="flex justify-between p-2.5 rounded bg-soc-surface border border-soc-border">
              <span className="text-soc-textSecondary">Active Provider</span>
              <span className="font-mono text-soc-accentTeal font-medium">
                {health?.ai_service?.details?.provider === 'gemini' ? 'Google Gemini API' : 'Deterministic Local Fallback'}
              </span>
            </div>
            <div className="flex justify-between p-2.5 rounded bg-soc-surface border border-soc-border">
              <span className="text-soc-textSecondary">Model Version</span>
              <span className="font-mono text-soc-textPrimary">
                {health?.ai_service?.details?.model || 'rule_based_correlator'}
              </span>
            </div>
            <div className="flex justify-between p-2.5 rounded bg-soc-surface border border-soc-border">
              <span className="text-soc-textSecondary">API Key Storage</span>
              <span className="font-mono text-emerald-400">
                Environment Variable (Never Exposed to Frontend)
              </span>
            </div>
          </div>
        </div>

        {/* Database & Storage */}
        <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
          <div className="flex items-center space-x-2.5 text-xs font-semibold uppercase tracking-wider text-soc-textPrimary">
            <HardDrive className="w-4 h-4 text-soc-accentBlue" />
            <span>Storage & File System</span>
          </div>
          <div className="space-y-3 text-xs">
            <div className="flex justify-between p-2.5 rounded bg-soc-surface border border-soc-border">
              <span className="text-soc-textSecondary">Database Engine</span>
              <span className="font-mono text-soc-textPrimary">SQLite 3 (ACID compliant)</span>
            </div>
            <div className="flex justify-between p-2.5 rounded bg-soc-surface border border-soc-border">
              <span className="text-soc-textSecondary">Uploads Partition</span>
              <span className="font-mono text-emerald-400">data/uploads (Active)</span>
            </div>
            <div className="flex justify-between p-2.5 rounded bg-soc-surface border border-soc-border">
              <span className="text-soc-textSecondary">Model Artifacts</span>
              <span className="font-mono text-emerald-400">artifacts/models (Active)</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
