import React from 'react';
import { NavTab } from './Sidebar';

export interface PrimaryNavigationProps {
  activeTab: NavTab;
  onTabChange: (tab: NavTab) => void;
}

export const PrimaryNavigation: React.FC<PrimaryNavigationProps> = ({
  activeTab,
  onTabChange,
}) => {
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

  return (
    <nav className="w-full bg-graphite-850 border-b border-graphite-750 shrink-0 select-none">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 flex items-center justify-between">
        {/* Navigation Tabs List */}
        <div className="flex space-x-1 overflow-x-auto py-2 scrollbar-none">
          {navItems.map((item) => {
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onTabChange(item.id)}
                className={`px-3 py-1.5 rounded text-xs font-sans font-medium transition cursor-pointer whitespace-nowrap flex items-center shrink-0 ${
                  isActive
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-bold shadow-xs'
                    : 'text-graphite-400 hover:text-white hover:bg-graphite-800 border border-transparent'
                }`}
              >
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        {/* Right Status Pill */}
        <div className="hidden lg:flex items-center space-x-2 text-[10px] font-mono text-graphite-500 shrink-0 pl-4">
          <span className="w-1.5 h-1.5 rounded-full bg-cyan-400" />
          <span>EVIDENCEOS WORKBENCH ACTIVE</span>
        </div>
      </div>
    </nav>
  );
};
