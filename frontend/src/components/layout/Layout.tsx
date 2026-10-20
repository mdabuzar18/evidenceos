import React from 'react';
import { Header } from './Header';
import { NavTab } from './Sidebar';
import { HealthResponse } from '../../types';

interface LayoutProps {
  children: React.ReactNode;
  activeTab: NavTab;
  onTabChange: (tab: NavTab) => void;
  health: HealthResponse | null;
  loading: boolean;
  onRefresh: () => void;
  activeCaseId?: string;
  activeCaseStatus?: string;
}

export const Layout: React.FC<LayoutProps> = ({
  children,
  activeTab,
  onTabChange,
  health,
  loading,
  onRefresh,
  activeCaseId,
  activeCaseStatus,
}) => {
  return (
    <div className="min-h-screen bg-[#fcfbf9] text-stone-900 flex flex-col font-sans">
      <Header
        activeTab={activeTab}
        onTabChange={onTabChange}
        health={health}
        loading={loading}
        onRefresh={onRefresh}
        activeCaseId={activeCaseId}
        activeCaseStatus={activeCaseStatus}
      />
      <main className="flex-1 overflow-y-auto">
        {children}
      </main>
    </div>
  );
};
