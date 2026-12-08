import React from 'react';
import { Shield, Activity, FileText, Database, Radio } from 'lucide-react';

export type NavTab = 'events' | 'activity' | 'policy' | 'status';

interface NavbarProps {
  activeTab: NavTab;
  onTabChange: (tab: NavTab) => void;
  systemConnected: boolean;
  gatewayConnected?: boolean;
  environment?: string;
}

export const Navbar: React.FC<NavbarProps> = ({
  activeTab,
  onTabChange,
  systemConnected,
  gatewayConnected,
}) => {
  const isReady = systemConnected && gatewayConnected !== false;

  return (
    <header className="bg-[#0d0d0d]/95 backdrop-blur border-b border-white/10 sticky top-0 z-30">
      <div className="max-w-6xl mx-auto px-4 sm:px-6">
        <div className="flex items-center justify-between h-14">
          {/* Brand */}
          <div
            className="flex items-center space-x-2.5 cursor-pointer"
            onClick={() => onTabChange('activity')}
          >
            <div className="w-8 h-8 rounded-lg bg-[#212121] border border-white/10 flex items-center justify-center text-[#ececec]">
              <Shield className="w-4 h-4" />
            </div>
            <span className="text-sm font-semibold text-[#ececec] tracking-tight">
              ARGUS AI
            </span>
          </div>

          {/* Navigation Tabs */}
          <nav className="flex items-center space-x-1" aria-label="Main Navigation">
            <button
              onClick={() => onTabChange('activity')}
              className={`flex items-center px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                activeTab === 'activity'
                  ? 'bg-[#212121] text-white'
                  : 'text-[#9b9b9b] hover:bg-[#171717] hover:text-[#ececec]'
              }`}
            >
              <Radio className="w-3.5 h-3.5 mr-1.5" />
              Live Check
            </button>

            <button
              onClick={() => onTabChange('events')}
              className={`flex items-center px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                activeTab === 'events'
                  ? 'bg-[#212121] text-white'
                  : 'text-[#9b9b9b] hover:bg-[#171717] hover:text-[#ececec]'
              }`}
            >
              <Database className="w-3.5 h-3.5 mr-1.5" />
              Activity Log
            </button>

            <button
              onClick={() => onTabChange('policy')}
              className={`flex items-center px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                activeTab === 'policy'
                  ? 'bg-[#212121] text-white'
                  : 'text-[#9b9b9b] hover:bg-[#171717] hover:text-[#ececec]'
              }`}
            >
              <FileText className="w-3.5 h-3.5 mr-1.5" />
              Policies
            </button>

            <button
              onClick={() => onTabChange('status')}
              className={`flex items-center px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                activeTab === 'status'
                  ? 'bg-[#212121] text-white'
                  : 'text-[#9b9b9b] hover:bg-[#171717] hover:text-[#ececec]'
              }`}
            >
              <Activity className="w-3.5 h-3.5 mr-1.5" />
              Status
            </button>
          </nav>

          {/* Compact Status Pill */}
          <div className="flex items-center">
            <div className="flex items-center space-x-1.5 px-2.5 py-1 rounded-full text-xs bg-[#171717] border border-white/10">
              <span
                className={`w-2 h-2 rounded-full ${
                  isReady ? 'bg-emerald-400' : 'bg-rose-500'
                }`}
                aria-hidden="true"
              />
              <span className="text-[#ececec] text-[11px] font-medium">
                {!systemConnected
                  ? 'Offline'
                  : gatewayConnected === false
                  ? 'Gateway Offline'
                  : 'Online'}
              </span>
            </div>
          </div>
        </div>
      </div>
    </header>
  );
};
