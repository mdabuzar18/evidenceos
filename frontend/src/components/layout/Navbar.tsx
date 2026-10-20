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
    <header className="h-16 border-b border-white/10 bg-slate-950/45 backdrop-blur-2xl sticky top-0 z-30 px-6 flex items-center justify-between shadow-[0_4px_30px_rgba(0,0,0,0.35)]">
      <div className="flex items-center space-x-3">
        <div className="relative w-9 h-9 rounded-xl bg-teal-500/15 border border-teal-400/30 flex items-center justify-center text-teal-400 shadow-[0_0_15px_rgba(20,184,166,0.25)]">
          <Shield className="w-5 h-5 drop-shadow-[0_0_8px_rgba(20,184,166,0.6)]" />
          <div className="absolute inset-0 rounded-xl bg-gradient-to-tr from-white/20 to-transparent pointer-events-none" />
        </div>
        <div>
          <div className="flex items-center space-x-2">
            <h1 className="text-sm font-extrabold tracking-wider bg-gradient-to-r from-white via-slate-200 to-teal-300 bg-clip-text text-transparent uppercase">
              X-IDS SOC PLATFORM
            </h1>
            <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-white/5 border border-white/10 text-teal-300 font-mono backdrop-blur-sm">
              v{health?.version || '1.0.0'}
            </span>
          </div>
          <p className="text-[11px] text-slate-400 hidden sm:block">
            Liquid Multi-Agent Intrusion Detection & Verifiable Incident Studio
          </p>
        </div>
      </div>

      <div className="flex items-center space-x-4">
        {/* Service badges */}
        <div className="hidden lg:flex items-center space-x-3 text-xs">
          <div className="flex items-center space-x-2 px-3 py-1.5 rounded-lg glass-surface">
            <Activity className="w-3.5 h-3.5 text-teal-400 drop-shadow-[0_0_6px_rgba(20,184,166,0.6)]" />
            <span className="text-slate-400">Backend:</span>
            <StatusPill
              status={isHealthy ? 'ONLINE' : 'DEGRADED'}
              variant={isHealthy ? 'healthy' : 'error'}
            />
          </div>

          <div className="flex items-center space-x-2 px-3 py-1.5 rounded-lg glass-surface">
            <Cpu className="w-3.5 h-3.5 text-blue-400 drop-shadow-[0_0_6px_rgba(59,130,246,0.6)]" />
            <span className="text-slate-400">AI Engine:</span>
            <span className="text-[11px] font-mono font-medium text-teal-300 drop-shadow-[0_0_8px_rgba(45,212,191,0.4)]">
              {health?.ai_service?.details?.provider === 'gemini' ? 'Gemini 2.5' : 'Local Fallback'}
            </span>
          </div>
        </div>

        {/* Refresh button */}
        <button
          onClick={onRefresh}
          disabled={loading}
          className="p-2 rounded-lg glass-surface hover:border-teal-400/40 text-slate-300 hover:text-white transition shadow-sm"
          title="Refresh SOC Status"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-teal-400' : ''}`} />
        </button>
      </div>
    </header>
  );
};
