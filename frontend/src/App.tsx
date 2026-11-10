import React, { useState, useEffect, useCallback } from 'react';
import { ApplicationShell } from './components/layout/ApplicationShell';
import { NavTab } from './components/layout/Sidebar';
import { OverviewPage } from './pages/OverviewPage';
import { AlertsPage } from './pages/AlertsPage';
import { DatasetsPage } from './pages/DatasetsPage';
import { ModelsPage } from './pages/ModelsPage';
import { InvestigationPage } from './pages/InvestigationPage';
import { ExplainabilityPage } from './pages/ExplainabilityPage';
import { DomainsPage } from './pages/DomainsPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { api } from './services/api';
import { HealthResponse } from './types';
import { AlertCircle, RefreshCw } from 'lucide-react';

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const fetchHealth = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await api.getHealth();
      setHealth(data);
    } catch (err: any) {
      setError(err?.message || 'Failed to connect to backend service.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchHealth();
    // Periodic status refresh every 30 seconds
    const interval = setInterval(fetchHealth, 30000);
    return () => clearInterval(interval);
  }, [fetchHealth]);

  // Support hash routing fallback for buttons
  useEffect(() => {
    const handleHashChange = () => {
      const hash = window.location.hash.replace('#', '') as NavTab;
      if (
        [
          'overview',
          'alerts',
          'datasets',
          'models',
          'investigation',
          'explainability',
          'domains',
          'reports',
          'settings',
        ].includes(hash)
      ) {
        setActiveTab(hash);
      }
    };

    window.addEventListener('hashchange', handleHashChange);
    return () => window.removeEventListener('hashchange', handleHashChange);
  }, []);

  const renderActivePage = () => {
    switch (activeTab) {
      case 'overview':
        return <OverviewPage health={health} onNavigate={setActiveTab} />;
      case 'alerts':
        return <AlertsPage />;
      case 'datasets':
        return <DatasetsPage />;
      case 'models':
        return <ModelsPage />;
      case 'investigation':
        return <InvestigationPage />;
      case 'explainability':
        return <ExplainabilityPage />;
      case 'domains':
        return <DomainsPage />;
      case 'reports':
        return <ReportsPage />;
      case 'settings':
        return <SettingsPage health={health} />;
      default:
        return <OverviewPage health={health} onNavigate={setActiveTab} />;
    }
  };

  return (
    <ApplicationShell
      activeTab={activeTab}
      onTabChange={setActiveTab}
      health={health}
      loading={loading}
      onRefresh={fetchHealth}
      activeCaseId="CASE-2026-0842"
      activeCaseStatus="verified"
    >
      {error && (
        <div className="mx-6 mt-4 p-3.5 rounded bg-vermilion-50 border border-vermilion-200 flex items-center justify-between text-xs text-vermilion-900 font-sans shadow-xs">
          <div className="flex items-center space-x-2">
            <AlertCircle className="w-4 h-4 text-vermilion-700 shrink-0" />
            <span>
              <strong>System Connectivity Notice:</strong> {error}. Ensure the FastAPI server is reachable on port 8000.
            </span>
          </div>
          <button
            onClick={fetchHealth}
            className="px-2.5 py-1 rounded bg-vermilion-100 hover:bg-vermilion-200 font-medium text-vermilion-900 text-xs flex items-center space-x-1 transition cursor-pointer"
          >
            <RefreshCw className="w-3 h-3" />
            <span>Retry</span>
          </button>
        </div>
      )}

      {renderActivePage()}
    </ApplicationShell>
  );
};

export default App;
