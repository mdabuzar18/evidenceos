import React from 'react';
import { Shield, Cpu, Activity, RefreshCw } from 'lucide-react';
import { HealthResponse } from '../../types';
import { StatusPill } from '../common/StatusPill';

interface NavbarProps {
  health: HealthResponse | null;
  loading: boolean;
  onRefresh: () => void;
}

export const Navbar: React.FC<NavbarProps> = ({ health, loading, onRefresh }) => {
  const isHealthy = health?.status === 'ok';

  return (
    <header className="h-16 border-b border-soc-border bg-soc-card/80 backdrop-blur sticky top-0 z-30 px-6 flex items-center justify-between">
      <div className="flex items-center space-x-3">
        <div className="w-9 h-9 rounded-lg bg-teal-500/10 border border-teal-500/30 flex items-center justify-center text-soc-accentTeal">
          <Shield className="w-5 h-5" />
        </div>
        <div>
          <div className="flex items-center space-x-2">
            <h1 className="text-sm font-bold tracking-wider text-soc-textPrimary uppercase">
              X-IDS SOC PLATFORM
            </h1>
            <span className="text-[10px] px-1.5 py-0.5 rounded bg-soc-border text-soc-textSecondary font-mono">
              v{health?.version || '1.0.0'}
            </span>
          </div>
          <p className="text-[11px] text-soc-textSecondary hidden sm:block">
            Explainable Intrusion Detection & Multi-Agent Investigation
          </p>
        </div>
      </div>

      <div className="flex items-center space-x-4">
        {/* Service badges */}
        <div className="hidden lg:flex items-center space-x-3 text-xs">
          <div className="flex items-center space-x-1.5 px-2.5 py-1 rounded bg-soc-surface border border-soc-border">
            <Activity className="w-3.5 h-3.5 text-soc-accentTeal" />
            <span className="text-soc-textSecondary">Backend:</span>
            <StatusPill
              status={isHealthy ? 'ONLINE' : 'DEGRADED'}
              variant={isHealthy ? 'healthy' : 'error'}
            />
          </div>

          <div className="flex items-center space-x-1.5 px-2.5 py-1 rounded bg-soc-surface border border-soc-border">
            <Cpu className="w-3.5 h-3.5 text-soc-accentBlue" />
            <span className="text-soc-textSecondary">AI Engine:</span>
            <span className="text-[11px] font-mono text-soc-accentTeal">
              {health?.ai_service?.details?.provider === 'gemini' ? 'Gemini 2.5' : 'Local Fallback'}
            </span>
          </div>
        </div>

        {/* Refresh button */}
        <button
          onClick={onRefresh}
          disabled={loading}
          className="p-2 rounded bg-soc-surface hover:bg-soc-border border border-soc-border text-soc-textSecondary hover:text-soc-textPrimary transition"
          title="Refresh SOC Status"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-soc-accentTeal' : ''}`} />
        </button>
      </div>
    </header>
  );
};
