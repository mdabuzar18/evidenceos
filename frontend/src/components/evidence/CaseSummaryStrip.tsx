import React from 'react';
import {
  FileDown,
  Calendar,
  User,
  Database,
  ShieldAlert,
  Hash,
} from 'lucide-react';
import { VerificationStatus } from './VerificationStatus';

interface CaseSummaryStripProps {
  caseId: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: string;
  datasetName: string;
  analyst?: string;
  timestamp: string;
  onExportReport?: () => void;
}

export const CaseSummaryStrip: React.FC<CaseSummaryStripProps> = ({
  caseId,
  category,
  severity,
  status,
  datasetName,
  analyst = 'Senior Lead Analyst (SOC)',
  timestamp,
  onExportReport,
}) => {
  const severityColors = {
    critical: 'bg-vermilion-50 text-vermilion-800 border-vermilion-200',
    high: 'bg-amber-50 text-amber-900 border-amber-200',
    medium: 'bg-stone-100 text-stone-800 border-stone-200',
    low: 'bg-slate-50 text-slate-800 border-slate-200',
  };

  return (
    <div className="bg-white border-b border-stone-200 px-6 py-3 flex flex-wrap items-center justify-between gap-4 text-xs font-sans">
      {/* Primary Case ID & Category */}
      <div className="flex items-center space-x-4">
        <div className="flex items-center space-x-1.5 font-mono text-stone-900 font-bold bg-stone-100 px-2.5 py-1 rounded border border-stone-200">
          <Hash className="w-3.5 h-3.5 text-stone-500" />
          <span>{caseId}</span>
        </div>

        <div>
          <span className="text-[10px] text-stone-500 uppercase tracking-wider block font-medium">
            Suspected Incident
          </span>
          <span className="font-serif font-bold text-sm text-stone-900">
            {category}
          </span>
        </div>

        <span
          className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider border ${
            severityColors[severity] || severityColors.medium
          }`}
        >
          {severity} Severity
        </span>

        <VerificationStatus status={status} size="sm" />
      </div>

      {/* Forensic Metadata Strip */}
      <div className="flex items-center space-x-5 text-stone-600 font-mono text-[11px]">
        <div className="flex items-center space-x-1.5" title="Dataset Evidence Source">
          <Database className="w-3.5 h-3.5 text-stone-400" />
          <span>Source: {datasetName}</span>
        </div>

        <div className="flex items-center space-x-1.5 hidden md:flex" title="Assigned Analyst">
          <User className="w-3.5 h-3.5 text-stone-400" />
          <span>{analyst}</span>
        </div>

        <div className="flex items-center space-x-1.5" title="Investigation Created Time">
          <Calendar className="w-3.5 h-3.5 text-stone-400" />
          <span>{new Date(timestamp).toLocaleString()}</span>
        </div>

        {onExportReport && (
          <button
            onClick={onExportReport}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-stone-900 hover:bg-stone-800 text-white rounded font-sans text-xs font-medium transition cursor-pointer"
          >
            <FileDown className="w-3.5 h-3.5" />
            <span>Export Report</span>
          </button>
        )}
      </div>
    </div>
  );
};
