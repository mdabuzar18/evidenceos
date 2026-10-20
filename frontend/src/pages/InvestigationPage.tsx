import React from 'react';
import { SearchCode, Users } from 'lucide-react';

export const InvestigationPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-soc-textPrimary uppercase tracking-wider flex items-center space-x-2">
            <SearchCode className="w-5 h-5 text-amber-400" />
            <span>Incident Investigation Workspace</span>
          </h2>
          <p className="text-xs text-soc-textSecondary mt-0.5">
            Coordinate specialized AI agents, inspect evidence references, and view verified timelines.
          </p>
        </div>
      </div>

      <div className="p-8 rounded-xl bg-soc-card border border-soc-border text-center space-y-3">
        <Users className="w-10 h-10 text-soc-textMuted mx-auto" />
        <h3 className="text-sm font-semibold text-soc-textPrimary">No Active Investigation Selected</h3>
        <p className="text-xs text-soc-textSecondary max-w-md mx-auto">
          Select an alert from the <span className="text-soc-accentBlue">Alerts Management</span> screen to launch an autonomous multi-agent investigation.
        </p>
      </div>
    </div>
  );
};
