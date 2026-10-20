import React from 'react';
import { GlobalHeader } from './GlobalHeader';
import { PrimaryNavigation } from './PrimaryNavigation';
import { NavTab } from './Sidebar';
import { HealthResponse } from '../../types';

export interface ApplicationShellProps {
  children: React.ReactNode;
  activeTab: NavTab;
  onTabChange: (tab: NavTab) => void;
  health: HealthResponse | null;
  loading: boolean;
  onRefresh: () => void;
  activeCaseId?: string;
  activeCaseStatus?: string;
}

export const ApplicationShell: React.FC<ApplicationShellProps> = ({
  children,
  activeTab,
  onTabChange,
  health,
  loading,
  onRefresh,
  activeCaseId = 'CASE-2026-0842',
  activeCaseStatus = 'verified',
}) => {
  return (
    <div className="min-h-screen bg-graphite-950 text-slate-100 flex flex-col font-sans tactical-grid selection:bg-cyan-500/30 selection:text-cyan-200">
      {/* ROW 1: Global Application Header */}
      <GlobalHeader
        health={health}
        loading={loading}
        onRefresh={onRefresh}
        activeCaseId={activeCaseId}
        activeCaseStatus={activeCaseStatus}
      />

      {/* ROW 2: Primary Navigation Bar */}
      <PrimaryNavigation
        activeTab={activeTab}
        onTabChange={onTabChange}
      />

      {/* ROW 3: Main Dashboard Content Container */}
      <main className="flex-1 w-full flex flex-col min-w-0">
        {children}
      </main>
    </div>
  );
};
