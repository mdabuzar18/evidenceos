import React from 'react';
import { ShieldAlert, Filter, Search } from 'lucide-react';

export const AlertsPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-soc-textPrimary uppercase tracking-wider flex items-center space-x-2">
            <ShieldAlert className="w-5 h-5 text-soc-accentBlue" />
            <span>Alerts Management</span>
          </h2>
          <p className="text-xs text-soc-textSecondary mt-0.5">
            Filter, triage, and initiate multi-agent investigations on detected security events.
          </p>
        </div>

        <div className="flex items-center space-x-3">
          <div className="relative">
            <Search className="w-4 h-4 text-soc-textMuted absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search by IP, category, or port..."
              className="pl-9 pr-3 py-1.5 rounded-lg bg-soc-card border border-soc-border text-xs text-soc-textPrimary placeholder-soc-textMuted focus:outline-none focus:border-soc-accentTeal"
            />
          </div>
          <button className="px-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-xs text-soc-textSecondary hover:text-soc-textPrimary flex items-center space-x-1.5">
            <Filter className="w-3.5 h-3.5" />
            <span>Filter</span>
          </button>
        </div>
      </div>

      <div className="p-8 rounded-xl bg-soc-card border border-soc-border text-center space-y-3">
        <ShieldAlert className="w-10 h-10 text-soc-textMuted mx-auto" />
        <h3 className="text-sm font-semibold text-soc-textPrimary">No Active Alerts Ingested Yet</h3>
        <p className="text-xs text-soc-textSecondary max-w-md mx-auto">
          Upload a dataset in <span className="text-soc-accentTeal">Dataset Management</span> or run model inference to generate detection alerts for multi-agent investigation.
        </p>
      </div>
    </div>
  );
};
