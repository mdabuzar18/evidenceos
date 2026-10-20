import React from 'react';
import { FileText } from 'lucide-react';

export const ReportsPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-soc-textPrimary uppercase tracking-wider flex items-center space-x-2">
            <FileText className="w-5 h-5 text-soc-accentTeal" />
            <span>Evidence-Based Incident Reports</span>
          </h2>
          <p className="text-xs text-soc-textSecondary mt-0.5">
            Audit-ready security summaries with verifiable timeline, evidence IDs, and PDF/JSON export.
          </p>
        </div>
      </div>

      <div className="p-8 rounded-xl bg-soc-card border border-soc-border text-center space-y-3">
        <FileText className="w-10 h-10 text-soc-textMuted mx-auto" />
        <h3 className="text-sm font-semibold text-soc-textPrimary">No Incident Reports Generated Yet</h3>
        <p className="text-xs text-soc-textSecondary max-w-md mx-auto">
          Completed investigations can be converted into forensic reports containing verifiable evidence chains.
        </p>
      </div>
    </div>
  );
};
