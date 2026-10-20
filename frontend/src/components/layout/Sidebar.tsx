import React from 'react';
import {
  LayoutDashboard,
  ShieldAlert,
  Database,
  BrainCircuit,
  SearchCode,
  Sparkles,
  FileText,
  Settings as SettingsIcon,
} from 'lucide-react';

export type NavTab =
  | 'overview'
  | 'alerts'
  | 'datasets'
  | 'models'
  | 'investigation'
  | 'explainability'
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
    <aside className="w-64 border-r border-soc-border bg-soc-card/95 flex flex-col justify-between p-4 shrink-0">
      <div className="space-y-6">
        <div className="px-3">
          <p className="text-[10px] font-bold tracking-wider text-soc-textMuted uppercase">
            SOC Operations
          </p>
        </div>

        <nav className="space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onTabChange(item.id)}
                className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-medium transition ${
                  isActive
                    ? 'bg-soc-accentTeal/10 text-soc-accentTeal border border-soc-accentTeal/30 shadow-sm'
                    : 'text-soc-textSecondary hover:bg-soc-surface hover:text-soc-textPrimary border border-transparent'
                }`}
              >
                <div className="flex items-center space-x-3">
                  <Icon className={`w-4 h-4 ${isActive ? 'text-soc-accentTeal' : 'text-soc-textMuted'}`} />
                  <span>{item.label}</span>
                </div>
                {item.badge !== undefined && item.badge !== null && item.badge > 0 && (
                  <span className="px-1.5 py-0.2 rounded-full text-[10px] font-mono bg-soc-surface border border-soc-border text-soc-accentTeal">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      <div className="p-3 rounded-lg bg-soc-surface/60 border border-soc-border text-[11px] space-y-1">
        <div className="flex items-center justify-between text-soc-textSecondary">
          <span>Environment</span>
          <span className="text-soc-textPrimary font-mono">macOS / M2</span>
        </div>
        <div className="flex items-center justify-between text-soc-textSecondary">
          <span>Storage</span>
          <span className="text-soc-accentTeal font-mono">SQLite (Local)</span>
        </div>
      </div>
    </aside>
  );
};
