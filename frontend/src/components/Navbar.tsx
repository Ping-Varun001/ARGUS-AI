import React from 'react';
import { Shield, Activity, FileText, Database } from 'lucide-react';

export type NavTab = 'events' | 'policy' | 'status';

interface NavbarProps {
  activeTab: NavTab;
  onTabChange: (tab: NavTab) => void;
  systemConnected: boolean;
  environment?: string;
}

export const Navbar: React.FC<NavbarProps> = ({
  activeTab,
  onTabChange,
  systemConnected,
  environment = 'development',
}) => {
  return (
    <header className="bg-gray-950/80 backdrop-blur border-b border-gray-800 sticky top-0 z-30">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between h-16">
          {/* Brand Logo & Title */}
          <div className="flex items-center space-x-3 cursor-pointer" onClick={() => onTabChange('events')}>
            <div className="w-9 h-9 rounded-lg bg-indigo-600/20 border border-indigo-500/40 flex items-center justify-center text-indigo-400 shadow-sm">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <span className="text-base font-bold text-white tracking-tight">ARGUS AI</span>
                <span className="text-[10px] uppercase font-mono font-bold tracking-widest text-indigo-300 bg-indigo-950/80 border border-indigo-800/60 px-1.5 py-0.5 rounded">
                  Gateway Console
                </span>
              </div>
              <p className="text-[11px] text-gray-400 hidden sm:block">
                Zero-Trust Proxy Gateway & Reviewer Dashboard
              </p>
            </div>
          </div>

          {/* Navigation Links */}
          <nav className="flex space-x-1" aria-label="Main Navigation">
            <button
              onClick={() => onTabChange('events')}
              className={`flex items-center px-3.5 py-2 rounded-md text-xs font-medium transition-colors ${
                activeTab === 'events'
                  ? 'bg-indigo-600/20 text-indigo-300 border border-indigo-500/40'
                  : 'text-gray-300 hover:bg-gray-800 hover:text-white border border-transparent'
              }`}
            >
              <Database className="w-4 h-4 mr-1.5" />
              Audit Events
            </button>

            <button
              onClick={() => onTabChange('policy')}
              className={`flex items-center px-3.5 py-2 rounded-md text-xs font-medium transition-colors ${
                activeTab === 'policy'
                  ? 'bg-indigo-600/20 text-indigo-300 border border-indigo-500/40'
                  : 'text-gray-300 hover:bg-gray-800 hover:text-white border border-transparent'
              }`}
            >
              <FileText className="w-4 h-4 mr-1.5" />
              Policy Rules
            </button>

            <button
              onClick={() => onTabChange('status')}
              className={`flex items-center px-3.5 py-2 rounded-md text-xs font-medium transition-colors ${
                activeTab === 'status'
                  ? 'bg-indigo-600/20 text-indigo-300 border border-indigo-500/40'
                  : 'text-gray-300 hover:bg-gray-800 hover:text-white border border-transparent'
              }`}
            >
              <Activity className="w-4 h-4 mr-1.5" />
              System Status
            </button>
          </nav>

          {/* Right side status indicators */}
          <div className="flex items-center space-x-3">
            <div className="flex items-center space-x-1.5 px-2.5 py-1 rounded-full text-xs font-mono bg-gray-900 border border-gray-800">
              <span
                className={`w-2 h-2 rounded-full ${
                  systemConnected ? 'bg-emerald-500 animate-pulse' : 'bg-rose-500'
                }`}
                aria-hidden="true"
              />
              <span className="text-gray-300 text-[11px]">
                {systemConnected ? 'API Connected' : 'API Offline'}
              </span>
            </div>

            <span className="hidden md:inline-block text-[11px] font-mono uppercase text-gray-500 border border-gray-800 px-2 py-0.5 rounded">
              env: {environment}
            </span>
          </div>
        </div>
      </div>
    </header>
  );
};
