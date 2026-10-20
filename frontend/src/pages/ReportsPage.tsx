import React from 'react';
import { FileText } from 'lucide-react';

export const ReportsPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-white uppercase tracking-wider flex items-center space-x-2">
            <FileText className="w-5 h-5 text-teal-400 drop-shadow-[0_0_8px_rgba(20,184,166,0.8)]" />
            <span>Evidence-Based Incident Reports</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Audit-ready security summaries with verifiable timeline, evidence IDs, and PDF/JSON export.
          </p>
        </div>
      </div>

      <div className="p-12 rounded-2xl glass-card text-center space-y-3">
        <FileText className="w-12 h-12 text-slate-600 mx-auto" />
        <h3 className="text-sm font-semibold text-slate-200">No Incident Reports Generated Yet</h3>
        <p className="text-xs text-slate-400 max-w-md mx-auto">
          Completed investigations can be converted into forensic reports containing verifiable evidence chains.
        </p>
      </div>
    </div>
  );
};
