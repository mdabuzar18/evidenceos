import React from 'react';
import {
  Search,
  Activity,
  Cpu,
  RefreshCw,
  FolderOpen,
  Hash,
} from 'lucide-react';
import { NavTab } from './Sidebar';
import { HealthResponse } from '../../types';
import { VerificationStatus } from '../evidence/VerificationStatus';

interface HeaderProps {
  activeTab: NavTab;
  onTabChange: (tab: NavTab) => void;
  health: HealthResponse | null;
  loading: boolean;
  onRefresh: () => void;
  activeCaseId?: string;
  activeCaseStatus?: string;
}

export const Header: React.FC<HeaderProps> = ({
  activeTab,
  onTabChange,
  health,
  loading,
  onRefresh,
  activeCaseId = 'CASE-2026-0842',
  activeCaseStatus = 'verified',
}) => {
  const isHealthy = health?.status === 'ok';

  const navItems: { id: NavTab; label: string }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'alerts', label: 'Alerts' },
    { id: 'investigation', label: 'Investigation' },
    { id: 'datasets', label: 'Datasets' },
    { id: 'models', label: 'Models' },
    { id: 'explainability', label: 'Explainability' },
    { id: 'reports', label: 'Reports' },
    { id: 'settings', label: 'Settings' },
  ];

  return (
    <header className="bg-white border-b border-stone-200 sticky top-0 z-40 select-none shadow-xs">
      {/* Top Primary Bar */}
      <div className="px-6 h-14 flex items-center justify-between gap-4">
        {/* Left: Product Wordmark & Active Case Badge */}
        <div className="flex items-center space-x-5 shrink-0">
          <div className="flex items-center space-x-2.5">
            <span className="w-3 h-3 bg-stone-900 rounded-xs" />
            <div className="flex items-baseline space-x-1.5">
              <span className="font-serif font-black tracking-wider text-base text-stone-900">
                EVIDENCEOS
              </span>
              <span className="text-[10px] font-mono text-stone-400 uppercase hidden sm:inline">
                Forensic Workbench
              </span>
            </div>
          </div>

          <div className="h-4 w-px bg-stone-300 hidden md:block" />

          {/* Active Case Context */}
          <div className="hidden lg:flex items-center space-x-2.5">
            <span className="text-[10px] uppercase font-mono text-stone-500 font-bold">
              Active Case:
            </span>
            <div className="flex items-center space-x-1.5 font-mono text-xs font-bold text-stone-800 bg-stone-100 px-2 py-0.5 rounded border border-stone-200">
              <Hash className="w-3 h-3 text-stone-500" />
              <span>{activeCaseId}</span>
            </div>
            <VerificationStatus status={activeCaseStatus} size="sm" />
          </div>
        </div>

        {/* Center: Global Search Bar */}
        <div className="flex-1 max-w-md mx-4 hidden md:block">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-stone-400 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search cases, evidence UIDs (EVD-...), IP addresses, protocols..."
              className="w-full pl-9 pr-4 py-1.5 bg-stone-50 border border-stone-300 rounded text-xs text-stone-900 placeholder-stone-400 focus:outline-none focus:bg-white focus:border-stone-800 transition font-mono"
            />
          </div>
        </div>

        {/* Right: Operational Status Indicators */}
        <div className="flex items-center space-x-3 text-xs font-mono shrink-0">
          <div className="hidden sm:flex items-center space-x-1.5 px-2.5 py-1 rounded bg-stone-50 border border-stone-200 text-stone-600">
            <Activity className="w-3 h-3 text-olive-700" />
            <span>API:</span>
            <span className={isHealthy ? 'text-olive-800 font-bold' : 'text-vermilion-700 font-bold'}>
              {isHealthy ? 'ONLINE' : 'DEGRADED'}
            </span>
          </div>

          <div className="hidden sm:flex items-center space-x-1.5 px-2.5 py-1 rounded bg-stone-50 border border-stone-200 text-stone-600">
            <Cpu className="w-3 h-3 text-stone-500" />
            <span>AI:</span>
            <span className="text-stone-900 font-bold">
              {health?.ai_service?.details?.provider === 'gemini' ? 'GEMINI' : 'LOCAL'}
            </span>
          </div>

          <button
            onClick={onRefresh}
            disabled={loading}
            className="p-1.5 rounded hover:bg-stone-100 border border-stone-200 text-stone-600 transition"
            title="Refresh System Status"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Secondary Navigation Strip */}
      <div className="px-6 border-t border-stone-200 bg-stone-50/50 flex items-center justify-between overflow-x-auto">
        <nav className="flex space-x-1 py-1">
          {navItems.map((item) => {
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onTabChange(item.id)}
                className={`px-3 py-1.5 rounded text-xs font-sans font-medium transition cursor-pointer whitespace-nowrap ${
                  isActive
                    ? 'bg-stone-900 text-white shadow-xs font-semibold'
                    : 'text-stone-600 hover:text-stone-900 hover:bg-stone-200/60'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>
      </div>
    </header>
  );
};
