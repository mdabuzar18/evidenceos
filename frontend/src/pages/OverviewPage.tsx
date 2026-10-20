import React from 'react';
import { HealthResponse } from '../types';
import { NavTab } from '../components/layout/Sidebar';
import { DashboardToolbar } from '../components/dashboard/DashboardToolbar';
import { NetworkTopologyPanel } from '../components/dashboard/NetworkTopologyPanel';
import { DetectionDistributionPanel } from '../components/dashboard/DetectionDistributionPanel';
import { TrafficAnalysisPanel } from '../components/dashboard/TrafficAnalysisPanel';
import { TelemetryStreamPanel } from '../components/dashboard/TelemetryStreamPanel';

export interface OverviewPageProps {
  health: HealthResponse | null;
  onNavigate: (tab: NavTab) => void;
}

export const OverviewPage: React.FC<OverviewPageProps> = ({ health, onNavigate }) => {
  return (
    <div className="w-full max-w-7xl mx-auto p-4 sm:p-6 lg:p-8 space-y-6 font-sans">
      {/* 1. Dashboard Toolbar: Operational Overview & Metrics */}
      <DashboardToolbar health={health} onNavigate={onNavigate} />

      {/* 2. Threat Activity Visualization: Network Topology & Entity Inspector */}
      <NetworkTopologyPanel onNavigate={onNavigate} />

      {/* 3. Analytical Panels: Detection Categories & Traffic Spikes */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6">
          <DetectionDistributionPanel onNavigate={onNavigate} />
        </div>
        <div className="lg:col-span-6">
          <TrafficAnalysisPanel onNavigate={onNavigate} />
        </div>
      </div>

      {/* 4. Real-Time Verified Event Telemetry Stream */}
      <TelemetryStreamPanel onNavigate={onNavigate} />
    </div>
  );
};

export default OverviewPage;
