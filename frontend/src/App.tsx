import React, { useState, useEffect, useCallback } from 'react';
import { Layout } from './components/layout/Layout';
import { NavTab } from './components/layout/Sidebar';
import { OverviewPage } from './pages/OverviewPage';
import { AlertsPage } from './pages/AlertsPage';
import { DatasetsPage } from './pages/DatasetsPage';
import { ModelsPage } from './pages/ModelsPage';
import { InvestigationPage } from './pages/InvestigationPage';
import { ExplainabilityPage } from './pages/ExplainabilityPage';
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
      case 'reports':
        return <ReportsPage />;
      case 'settings':
        return <SettingsPage health={health} />;
      default:
        return <OverviewPage health={health} onNavigate={setActiveTab} />;
    }
  };

  return (
    <Layout
      activeTab={activeTab}
      onTabChange={setActiveTab}
      health={health}
      loading={loading}
      onRefresh={fetchHealth}
    >
      {error && (
        <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 flex items-center justify-between text-xs text-red-400">
          <div className="flex items-center space-x-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>
              <strong>Connection Warning:</strong> {error}. Ensure FastAPI backend is running on port 8000.
            </span>
          </div>
          <button
            onClick={fetchHealth}
            className="px-2.5 py-1 rounded bg-red-500/20 hover:bg-red-500/30 font-medium flex items-center space-x-1 transition"
          >
            <RefreshCw className="w-3 h-3" />
            <span>Retry</span>
          </button>
        </div>
      )}

      {renderActivePage()}
    </Layout>
  );
};

export default App;
