import React from 'react';
import { ShieldAlert, Filter, Search } from 'lucide-react';

export const AlertsPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-white uppercase tracking-wider flex items-center space-x-2">
            <ShieldAlert className="w-5 h-5 text-blue-400 drop-shadow-[0_0_8px_rgba(59,130,246,0.8)]" />
            <span>Alerts Management</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Filter, triage, and initiate multi-agent investigations on detected security events.
          </p>
        </div>

        <div className="flex items-center space-x-3">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search by IP, category, or port..."
              className="pl-9 pr-3.5 py-2 rounded-xl glass-input text-xs text-white placeholder-slate-500 focus:outline-none"
            />
          </div>
          <button className="px-3.5 py-2 rounded-xl glass-surface text-xs text-slate-300 hover:text-white flex items-center space-x-1.5 transition">
            <Filter className="w-3.5 h-3.5" />
            <span>Filter</span>
          </button>
        </div>
      </div>

      <div className="p-12 rounded-2xl glass-card text-center space-y-3">
        <ShieldAlert className="w-12 h-12 text-slate-600 mx-auto" />
        <h3 className="text-sm font-semibold text-slate-200">No Active Alerts Ingested Yet</h3>
        <p className="text-xs text-slate-400 max-w-md mx-auto">
          Upload a dataset in <span className="text-teal-300 font-medium">Dataset Management</span> or run model inference to generate detection alerts for multi-agent investigation.
        </p>
      </div>
    </div>
  );
};
