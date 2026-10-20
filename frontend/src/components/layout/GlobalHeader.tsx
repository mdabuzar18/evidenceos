import React from 'react';
import {
  Shield,
  Search,
  Hash,
  Cpu,
  RefreshCw,
  Activity,
} from 'lucide-react';
import { HealthResponse } from '../../types';
import { VerificationStatus } from '../evidence/VerificationStatus';

export interface GlobalHeaderProps {
  health: HealthResponse | null;
  loading: boolean;
  onRefresh: () => void;
  activeCaseId?: string;
  activeCaseStatus?: string;
}

export const GlobalHeader: React.FC<GlobalHeaderProps> = ({
  health,
  loading,
  onRefresh,
  activeCaseId = 'CASE-2026-0842',
  activeCaseStatus = 'verified',
}) => {
  const isHealthy = health?.status === 'ok';

  return (
    <header className="w-full bg-graphite-900 border-b border-graphite-750 shrink-0 select-none">
      <div className="max-w-7xl mx-auto h-14 px-4 sm:px-6 flex items-center justify-between gap-3">
        {/* Left: Product Wordmark & Active Case Identifier */}
        <div className="flex items-center space-x-3 sm:space-x-4 shrink-0 min-w-0">
          {/* Logo */}
          <div className="flex items-center space-x-2 shrink-0">
            <div className="w-7 h-7 rounded bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              <Shield className="w-4 h-4" />
            </div>
            <div className="flex items-baseline space-x-1.5">
              <span className="font-serif font-black tracking-wider text-sm sm:text-base text-white">
                EVIDENCEOS
              </span>
              <span className="text-[9px] font-mono text-cyan-400 uppercase hidden sm:inline tracking-widest font-bold">
                FORENSICS
              </span>
            </div>
          </div>

          <div className="h-4 w-px bg-graphite-700 hidden md:block shrink-0" />

          {/* Active Case Context */}
          <div className="hidden md:flex items-center space-x-2 shrink-0">
            <span className="text-[10px] uppercase font-mono text-graphite-400 font-bold hidden xl:inline">
              CASE:
            </span>
            <div className="flex items-center space-x-1 font-mono text-xs font-bold text-cyan-300 bg-graphite-950 px-2.5 py-0.5 rounded border border-cyan-500/30">
              <Hash className="w-3 h-3 text-cyan-500 shrink-0" />
              <span>{activeCaseId}</span>
            </div>
            <div className="hidden lg:block">
              <VerificationStatus status={activeCaseStatus} size="sm" />
            </div>
          </div>
        </div>

        {/* Center: Global Forensic Search */}
        <div className="flex-1 max-w-xs md:max-w-sm lg:max-w-md mx-2 hidden sm:block min-w-0">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-graphite-400 absolute left-3 top-2.5 pointer-events-none" />
            <input
              type="text"
              placeholder="Search telemetry, evidence UIDs (EVD-...), IPs..."
              className="w-full pl-9 pr-3 py-1.5 bg-graphite-950 border border-graphite-700 rounded text-xs text-white placeholder-graphite-500 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 transition font-mono truncate"
            />
          </div>
        </div>

        {/* Right: Operational Telemetry Status */}
        <div className="flex items-center space-x-2 sm:space-x-3 text-xs font-mono shrink-0">
          <div className="flex items-center space-x-1.5 px-2.5 py-1 rounded bg-graphite-950 border border-graphite-750">
            <div className={`w-2 h-2 rounded-full ${isHealthy ? 'bg-olive-500 animate-pulse' : 'bg-vermilion-500'}`} />
            <span className="text-graphite-400 text-[10px]">API:</span>
            <span className={isHealthy ? 'text-olive-400 font-bold text-[10px]' : 'text-vermilion-400 font-bold text-[10px]'}>
              {isHealthy ? 'ONLINE' : 'DEGRADED'}
            </span>
          </div>

          <div className="hidden lg:flex items-center space-x-1.5 px-2.5 py-1 rounded bg-graphite-950 border border-graphite-750">
            <Cpu className="w-3 h-3 text-cyan-400" />
            <span className="text-graphite-400 text-[10px]">AI:</span>
            <span className="text-cyan-300 font-bold text-[10px]">
              {health?.ai_service?.details?.provider === 'gemini' ? 'GEMINI' : 'LOCAL'}
            </span>
          </div>

          <button
            onClick={onRefresh}
            disabled={loading}
            className="p-1.5 rounded hover:bg-graphite-800 bg-graphite-950 border border-graphite-700 text-graphite-300 hover:text-white transition cursor-pointer"
            title="Refresh System Status"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
          </button>
        </div>
      </div>
    </header>
  );
};
