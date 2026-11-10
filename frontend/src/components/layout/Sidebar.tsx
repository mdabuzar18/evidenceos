import React from 'react';
import {
  LayoutDashboard,
  ShieldAlert,
  Database,
  BrainCircuit,
  SearchCode,
  Sparkles,
  FileText,
  Globe,
  Settings as SettingsIcon,
} from 'lucide-react';

export type NavTab =
  | 'overview'
  | 'alerts'
  | 'datasets'
  | 'models'
  | 'investigation'
  | 'explainability'
  | 'domains'
  | 'reports'
  | 'settings';

interface SidebarProps {
  activeTab: NavTab;
  onTabChange: (tab: NavTab) => void;
  badgeCounts?: {
    alerts?: number;
    datasets?: number;
    models?: number;
    investigations?: number;
  };
}

export const Sidebar: React.FC<SidebarProps> = ({ activeTab, onTabChange, badgeCounts }) => {
  const navItems = [
    {
      id: 'overview' as NavTab,
      label: 'Security Overview',
      icon: LayoutDashboard,
      badge: null,
    },
    {
      id: 'alerts' as NavTab,
      label: 'Alerts Management',
      icon: ShieldAlert,
      badge: badgeCounts?.alerts,
    },
    {
      id: 'datasets' as NavTab,
      label: 'Dataset Management',
      icon: Database,
      badge: badgeCounts?.datasets,
    },
    {
      id: 'models' as NavTab,
      label: 'Model & Training',
      icon: BrainCircuit,
      badge: badgeCounts?.models,
    },
    {
      id: 'investigation' as NavTab,
      label: 'Investigation Studio',
      icon: SearchCode,
      badge: badgeCounts?.investigations,
    },
    {
      id: 'explainability' as NavTab,
      label: 'Explainability & SHAP',
      icon: Sparkles,
      badge: null,
    },
    {
      id: 'domains' as NavTab,
      label: 'URL Threat Intelligence',
      icon: Globe,
      badge: null,
    },
    {
      id: 'reports' as NavTab,
      label: 'Incident Reports',
      icon: FileText,
      badge: null,
    },
    {
      id: 'settings' as NavTab,
      label: 'System Settings',
      icon: SettingsIcon,
      badge: null,
    },
  ];

  return (
    <aside className="w-64 border-r border-white/10 bg-slate-950/40 backdrop-blur-2xl flex flex-col justify-between p-4 shrink-0 shadow-[4px_0_30px_rgba(0,0,0,0.3)]">
      <div className="space-y-6">
        <div className="px-3">
          <p className="text-[10px] font-bold tracking-widest text-teal-400/80 uppercase">
            SOC Navigation
          </p>
        </div>

        <nav className="space-y-1.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onTabChange(item.id)}
                className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-xs font-medium transition duration-200 relative overflow-hidden ${
                  isActive
                    ? 'bg-gradient-to-r from-teal-500/20 via-teal-500/10 to-transparent text-teal-300 border border-teal-400/30 shadow-[0_0_20px_rgba(20,184,166,0.15)]'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-white/[0.04] border border-transparent'
                }`}
              >
                {isActive && (
                  <div className="absolute left-0 top-0 bottom-0 w-1 bg-gradient-to-b from-teal-400 to-blue-500 rounded-r" />
                )}
                <div className="flex items-center space-x-3">
                  <Icon
                    className={`w-4 h-4 transition ${
                      isActive
                        ? 'text-teal-400 drop-shadow-[0_0_8px_rgba(20,184,166,0.7)]'
                        : 'text-slate-500'
                    }`}
                  />
                  <span>{item.label}</span>
                </div>
                {item.badge !== undefined && item.badge !== null && item.badge > 0 && (
                  <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-teal-500/15 border border-teal-400/30 text-teal-300 shadow-[0_0_10px_rgba(20,184,166,0.2)]">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      <div className="p-3.5 rounded-xl glass-surface text-[11px] space-y-1.5">
        <div className="flex items-center justify-between text-slate-400">
          <span>Environment</span>
          <span className="text-slate-200 font-mono">macOS / M2</span>
        </div>
        <div className="flex items-center justify-between text-slate-400">
          <span>Theme</span>
          <span className="text-teal-300 font-mono font-medium drop-shadow-[0_0_6px_rgba(45,212,191,0.4)]">
            Liquid Glass
          </span>
        </div>
      </div>
    </aside>
  );
};
