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
    <div className="min-h-screen bg-soc-bg text-soc-textPrimary flex flex-col">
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
        <main className="flex-1 overflow-y-auto p-6 bg-soc-bg">
          <div className="max-w-7xl mx-auto space-y-6">{children}</div>
        </main>
      </div>
    </div>
  );
};
