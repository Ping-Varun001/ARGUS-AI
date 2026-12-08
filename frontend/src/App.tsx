import { useState, useEffect } from 'react';
import { Navbar, type NavTab } from './components/Navbar';
import { EventsPage } from './pages/EventsPage';
import { EventDetailPage } from './pages/EventDetailPage';
import { LiveActivityPage } from './pages/LiveActivityPage';
import { PolicyRulesPage } from './pages/PolicyRulesPage';
import { SystemStatusPage } from './pages/SystemStatusPage';
import { fetchGatewayHealth } from './api/client';

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('activity');
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [systemConnected, setSystemConnected] = useState<boolean>(true);
  const [gatewayConnected, setGatewayConnected] = useState<boolean | undefined>(undefined);

  // Check API and mitmproxy Gateway health on mount and periodically
  useEffect(() => {
    const checkHealth = async () => {
      try {
        const res = await fetch('/health');
        if (res.ok) {
          setSystemConnected(true);
          try {
            const gw = await fetchGatewayHealth();
            setGatewayConnected(gw.gateway_available);
          } catch {
            setGatewayConnected(false);
          }
        } else {
          setSystemConnected(false);
          setGatewayConnected(false);
        }
      } catch {
        setSystemConnected(false);
        setGatewayConnected(false);
      }
    };

    checkHealth();
    const interval = setInterval(checkHealth, 15000);
    return () => clearInterval(interval);
  }, []);

  const handleTabChange = (tab: NavTab) => {
    setActiveTab(tab);
    setSelectedEventId(null); // Return to list view on tab switch
  };

  const handleInspectEvent = (eventId: string) => {
    setActiveTab('events');
    setSelectedEventId(eventId);
  };

  return (
    <div className="min-h-screen bg-[#0d0d0d] text-[#ececec] flex flex-col font-sans">
      {/* Top Navigation */}
      <Navbar
        activeTab={activeTab}
        onTabChange={handleTabChange}
        systemConnected={systemConnected}
        gatewayConnected={gatewayConnected}
        environment="development"
      />

      {/* Main Content Container */}
      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-6">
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

        {activeTab === 'activity' && (
          <LiveActivityPage onInspectEvent={handleInspectEvent} />
        )}

        {activeTab === 'policy' && <PolicyRulesPage />}

        {activeTab === 'status' && <SystemStatusPage />}
      </main>

      {/* Minimal Footer */}
      <footer className="border-t border-white/10 bg-[#0d0d0d] py-3 text-center text-[11px] text-[#666666]">
        <div className="max-w-6xl mx-auto px-4 flex items-center justify-between">
          <span>ARGUS AI</span>
          <span>Security Gateway</span>
        </div>
      </footer>
    </div>
  );
}

export default App;
