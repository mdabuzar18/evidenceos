import React from 'react';
import { SearchCode, Users } from 'lucide-react';

export const InvestigationPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-white uppercase tracking-wider flex items-center space-x-2">
            <SearchCode className="w-5 h-5 text-amber-400 drop-shadow-[0_0_8px_rgba(245,158,11,0.8)]" />
            <span>Incident Investigation Workspace</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Coordinate specialized AI agents, inspect evidence references, and view verified timelines.
          </p>
        </div>
      </div>

      <div className="p-12 rounded-2xl glass-card text-center space-y-3">
        <Users className="w-12 h-12 text-slate-600 mx-auto" />
        <h3 className="text-sm font-semibold text-slate-200">No Active Investigation Selected</h3>
        <p className="text-xs text-slate-400 max-w-md mx-auto">
          Select an alert from the <span className="text-blue-300 font-medium">Alerts Management</span> screen to launch an autonomous multi-agent investigation.
        </p>
      </div>
    </div>
  );
};
