import React, { useState } from 'react';
import {
  Search,
  Activity,
  Cpu,
  RefreshCw,
  Hash,
  Shield,
  Menu,
  X,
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
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const isHealthy = health?.status === 'ok';

  const navItems: { id: NavTab; label: string }[] = [
    { id: 'overview', label: 'Command Overview' },
    { id: 'investigation', label: 'Investigation Studio' },
    { id: 'alerts', label: 'Alert Triage' },
    { id: 'datasets', label: 'Dataset Telemetry' },
    { id: 'models', label: 'Detection Models' },
    { id: 'explainability', label: 'XAI & SHAP' },
    { id: 'reports', label: 'Forensic Reports' },
    { id: 'settings', label: 'Diagnostics' },
  ];

  const handleTabClick = (id: NavTab) => {
    onTabChange(id);
    setMobileMenuOpen(false);
  };

  return (
    <header className="w-full shrink-0 select-none shadow-md sticky top-0 z-40 bg-graphite-900 border-b border-graphite-700">
      {/* ROW 1: Global Brand & Primary Controls Header */}
      <div className="w-full bg-graphite-850 border-b border-graphite-750 px-4 sm:px-6">
        <div className="max-w-7xl mx-auto h-14 flex items-center justify-between gap-3 sm:gap-4">
          {/* Left: Product Wordmark & Case Badge */}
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
                  COMMAND
                </span>
              </div>
            </div>

            <div className="h-4 w-px bg-graphite-700 hidden md:block shrink-0" />

            {/* Active Case Context (Desktop & Tablet) */}
            <div className="hidden md:flex items-center space-x-2 shrink-0">
              <span className="text-[10px] uppercase font-mono text-graphite-400 font-bold hidden xl:inline">
                ACTIVE CASE:
              </span>
              <div className="flex items-center space-x-1 font-mono text-xs font-bold text-cyan-300 bg-graphite-900 px-2 py-0.5 rounded border border-cyan-500/30">
                <Hash className="w-3 h-3 text-cyan-500 shrink-0" />
                <span className="truncate max-w-[120px]">{activeCaseId}</span>
              </div>
              <div className="hidden lg:block">
                <VerificationStatus status={activeCaseStatus} size="sm" />
              </div>
            </div>
          </div>

          {/* Center: Global Search Bar */}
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

          {/* Right: Operational Status Indicators & Mobile Hamburger */}
          <div className="flex items-center space-x-2 sm:space-x-3 text-xs font-mono shrink-0">
            <div className="hidden sm:flex items-center space-x-1.5 px-2 py-1 rounded bg-graphite-900 border border-graphite-750">
              <div className="w-2 h-2 rounded-full bg-olive-500 animate-pulse" />
              <span className="text-graphite-400 text-[10px]">API:</span>
              <span className={isHealthy ? 'text-olive-400 font-bold text-[10px]' : 'text-vermilion-500 font-bold text-[10px]'}>
                {isHealthy ? 'ONLINE' : 'DEGRADED'}
              </span>
            </div>

            <div className="hidden lg:flex items-center space-x-1.5 px-2 py-1 rounded bg-graphite-900 border border-graphite-750">
              <Cpu className="w-3 h-3 text-cyan-400" />
              <span className="text-graphite-400 text-[10px]">AI:</span>
              <span className="text-cyan-300 font-bold text-[10px]">
                {health?.ai_service?.details?.provider === 'gemini' ? 'GEMINI' : 'LOCAL'}
              </span>
            </div>

            <button
              onClick={onRefresh}
              disabled={loading}
              className="p-1.5 rounded hover:bg-graphite-750 bg-graphite-900 border border-graphite-700 text-graphite-300 hover:text-white transition cursor-pointer"
              title="Refresh System Status"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            </button>

            {/* Mobile Hamburger Button */}
            <button
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
              className="p-1.5 rounded hover:bg-graphite-750 bg-graphite-900 border border-graphite-700 text-graphite-300 hover:text-white transition cursor-pointer md:hidden"
              aria-label="Toggle navigation menu"
            >
              {mobileMenuOpen ? <X className="w-4 h-4 text-cyan-400" /> : <Menu className="w-4 h-4" />}
            </button>
          </div>
        </div>
      </div>

      {/* ROW 2: Global Navigation Bar (Separate dedicated layout row) */}
      <div className="w-full bg-graphite-900 px-4 sm:px-6">
        <div className="max-w-7xl mx-auto flex items-center justify-between overflow-x-auto py-1">
          {/* Desktop/Tablet Horizontal Navigation Tabs */}
          <nav className="flex space-x-1 shrink-0 py-0.5">
            {navItems.map((item) => {
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => handleTabClick(item.id)}
                  className={`px-3 py-1.5 rounded text-xs font-sans font-medium transition cursor-pointer whitespace-nowrap flex items-center space-x-1.5 ${
                    isActive
                      ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-bold shadow-xs'
                      : 'text-graphite-400 hover:text-white hover:bg-graphite-800 border border-transparent'
                  }`}
                >
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>

          {/* Sub-label showing system time */}
          <div className="hidden xl:flex items-center space-x-2 text-[11px] font-mono text-graphite-500 pr-2">
            <span>UTC-SYNC: ACTIVE</span>
          </div>
        </div>
      </div>

      {/* Mobile Collapsible Drawer (Rendered cleanly below navigation on small viewports) */}
      {mobileMenuOpen && (
        <div className="md:hidden bg-graphite-950 border-t border-graphite-750 px-4 py-3 space-y-3">
          {/* Mobile Search */}
          <div className="relative sm:hidden">
            <Search className="w-3.5 h-3.5 text-graphite-400 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search telemetry..."
              className="w-full pl-9 pr-3 py-1.5 bg-graphite-900 border border-graphite-700 rounded text-xs text-white placeholder-graphite-500 font-mono"
            />
          </div>

          {/* Mobile Case Status */}
          <div className="flex items-center justify-between p-2 rounded bg-graphite-900 border border-graphite-800 text-xs font-mono">
            <div className="flex items-center space-x-1.5 text-cyan-300">
              <Hash className="w-3 h-3 text-cyan-500" />
              <span>{activeCaseId}</span>
            </div>
            <VerificationStatus status={activeCaseStatus} size="sm" />
          </div>

          {/* Mobile Nav Links */}
          <div className="grid grid-cols-2 gap-1.5 pt-1">
            {navItems.map((item) => {
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => handleTabClick(item.id)}
                  className={`p-2 rounded text-xs font-sans text-left transition ${
                    isActive
                      ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-bold'
                      : 'text-graphite-400 hover:text-white bg-graphite-900 border border-graphite-800'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </div>
        </div>
      )}
    </header>
  );
};
