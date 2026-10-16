import { useState, useEffect } from 'react';
import { Navbar, type NavTab } from './components/Navbar';
import { EventsPage } from './pages/EventsPage';
import { EventDetailPage } from './pages/EventDetailPage';
import { PolicyRulesPage } from './pages/PolicyRulesPage';
import { SystemStatusPage } from './pages/SystemStatusPage';

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('events');
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [systemConnected, setSystemConnected] = useState<boolean>(true);

  // Check health on mount
  useEffect(() => {
    const checkHealth = async () => {
      try {
        const res = await fetch('/health');
        if (res.ok) {
          setSystemConnected(true);
        } else {
          setSystemConnected(false);
        }
      } catch {
        setSystemConnected(false);
      }
    };

    checkHealth();
    const interval = setInterval(checkHealth, 30000);
    return () => clearInterval(interval);
  }, []);

  const handleTabChange = (tab: NavTab) => {
    setActiveTab(tab);
    setSelectedEventId(null); // Return to list view on tab switch
  };

  return (
    <div className="min-h-screen bg-[#0B0F17] text-gray-200 flex flex-col font-sans">
      {/* Top Navigation */}
      <Navbar
        activeTab={activeTab}
        onTabChange={handleTabChange}
        systemConnected={systemConnected}
        environment="development"
      />

      {/* Main Content Container */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6">
        {activeTab === 'events' && (
          <>
            {selectedEventId ? (
              <EventDetailPage
                eventId={selectedEventId}
                onBack={() => setSelectedEventId(null)}
              />
            ) : (
              <EventsPage onSelectEvent={(id) => setSelectedEventId(id)} />
            )}
          </>
        )}

        {activeTab === 'policy' && <PolicyRulesPage />}

        {activeTab === 'status' && <SystemStatusPage />}
      </main>

      {/* Footer */}
      <footer className="border-t border-gray-800/80 bg-gray-950/60 py-4 text-center text-xs text-gray-500">
        <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>ARGUS AI — Enterprise Zero-Trust Proxy Security Gateway</span>
          <span className="font-mono text-[11px] text-gray-500">
            Tripartite Status Separation: Policy Decision · Inspection Status · Enforcement Outcome
          </span>
        </div>
      </footer>
    </div>
  );
}

export default App;
