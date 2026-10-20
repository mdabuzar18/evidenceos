import React from 'react';
import { Navbar } from './Navbar';
import { Sidebar, NavTab } from './Sidebar';
import { HealthResponse } from '../../types';

interface LayoutProps {
  children: React.ReactNode;
  activeTab: NavTab;
  onTabChange: (tab: NavTab) => void;
  health: HealthResponse | null;
  loading: boolean;
  onRefresh: () => void;
}

export const Layout: React.FC<LayoutProps> = ({
  children,
  activeTab,
  onTabChange,
  health,
  loading,
  onRefresh,
}) => {
  return (
    <div className="relative min-h-screen text-slate-100 flex flex-col font-sans selection:bg-teal-400 selection:text-slate-950">
      {/* Liquid Glass Dynamic Ambient Background */}
      <div className="liquid-bg-layer">
        <div className="liquid-orb-1" />
        <div className="liquid-orb-2" />
        <div className="liquid-orb-3" />
      </div>

      {/* Main Glass Application Container */}
      <div className="relative z-10 flex flex-col min-h-screen">
        <Navbar health={health} loading={loading} onRefresh={onRefresh} />
        <div className="flex-1 flex overflow-hidden">
          <Sidebar
            activeTab={activeTab}
            onTabChange={onTabChange}
            badgeCounts={{
              alerts: health?.stats?.alerts,
              datasets: health?.stats?.datasets,
              models: health?.stats?.models,
              investigations: health?.stats?.investigations,
            }}
          />
          <main className="flex-1 overflow-y-auto p-6 md:p-8">
            <div className="max-w-7xl mx-auto space-y-6">{children}</div>
          </main>
        </div>
      </div>
    </div>
  );
};
