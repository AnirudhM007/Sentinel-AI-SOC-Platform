import { useState, useEffect } from 'react';
import { Navbar } from './components/Navbar';
import { Dashboard } from './pages/Dashboard';
import { LogExplorer } from './pages/LogExplorer';
import { AlertsView } from './pages/AlertsView';
import { InvestigationView } from './pages/InvestigationView';
import { ScenariosView } from './pages/ScenariosView';
import { SettingsView } from './pages/SettingsView';
import { apiClient } from './api/client';
import { Alert } from './types';

export function App() {
  const [activeTab, setActiveTab] = useState(() =>
    new URLSearchParams(window.location.search).get('open') === 'scenarios' ? 'scenarios' : 'dashboard'
  );
  const [maxUpload, setMaxUpload] = useState<number>();
  const [mockMode, setMockMode] = useState<boolean>(true);
  const [investigationContext, setInvestigationContext] = useState<{
    ml?: boolean;
    investigation_id?: string;
    alert_id?: string;
    title?: string;
  }>({});

  const refreshSettings = async () => {
    try {
      const data = await apiClient.getSettings();
      setMockMode(data.mock_mode);
      setMaxUpload(data.max_upload_size_mb);
    } catch (e) {
      console.warn('Backend server may not be running yet:', e);
    }
  };

  useEffect(() => {
    refreshSettings();
  }, []);

  const handleNavigate = (tab: string, context?: any) => {
    if (tab === activeTab && !context) return;
    if (window.location.search === '?open=scenarios') window.history.replaceState(null, '', '/dashboard');
    setInvestigationContext(context ?? {});
    setActiveTab(tab);
    window.scrollTo({ top: 0, behavior: 'instant' });
  };

  const handleStartAlertInvestigation = (alert: Alert) => {
    handleNavigate('investigation', alert.investigation_id
      ? { investigation_id: alert.investigation_id }
      : { alert_id: alert.alert_id, title: alert.title });
  };

  return (
    <div className="min-h-screen bg-canvas text-zinc-100 flex flex-col selection:bg-emerald-300 selection:text-black">
      {/* Top Navbar */}
      <Navbar
        activeTab={activeTab}
        setActiveTab={(tab) => handleNavigate(tab)}
        mockMode={mockMode}
      />

      {/* Main Content Area */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6 sm:py-8">
        {activeTab === 'dashboard' && (
          <Dashboard onNavigate={handleNavigate} />
        )}

        {activeTab === 'logs' && (
          <LogExplorer />
        )}

        {activeTab === 'alerts' && (
          <AlertsView initialML={investigationContext.ml} initialAlertId={investigationContext.alert_id} onStartInvestigation={handleStartAlertInvestigation} />
        )}

        {activeTab === 'investigation' && (
          <InvestigationView
            initialInvestigationId={investigationContext.investigation_id}
            initialAlertId={investigationContext.alert_id}
            initialTitle={investigationContext.title}
          />
        )}

        {activeTab === 'scenarios' && (
          <ScenariosView maxUpload={maxUpload} onNavigate={handleNavigate} />
        )}

        {activeTab === 'settings' && (
          <SettingsView onSettingsUpdated={refreshSettings} />
        )}
      </main>

    </div>
  );
}

export default App;
