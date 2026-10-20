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
    critical: 'bg-vermilion-500/15 text-vermilion-400 border-vermilion-500/30',
    high: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
    medium: 'bg-slate-700/40 text-slate-300 border-slate-600',
    low: 'bg-cyan-500/10 text-cyan-300 border-cyan-500/20',
  };

  return (
    <div className="bg-graphite-900 border-b border-graphite-700/80 px-6 py-3 flex flex-wrap items-center justify-between gap-4 text-xs font-sans">
      {/* Primary Case ID & Category */}
      <div className="flex items-center space-x-4">
        <div className="flex items-center space-x-1.5 font-mono text-cyan-300 font-bold bg-graphite-850 px-2.5 py-1 rounded border border-cyan-500/30">
          <Hash className="w-3.5 h-3.5 text-cyan-500" />
          <span>{caseId}</span>
        </div>

        <div>
          <span className="text-[10px] text-graphite-400 uppercase tracking-wider block font-medium">
            Suspected Incident
          </span>
          <span className="font-serif font-bold text-sm text-white">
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
      <div className="flex items-center space-x-5 text-graphite-400 font-mono text-[11px]">
        <div className="flex items-center space-x-1.5" title="Dataset Evidence Source">
          <Database className="w-3.5 h-3.5 text-cyan-400" />
          <span>Source: <span className="text-slate-300">{datasetName}</span></span>
        </div>

        <div className="flex items-center space-x-1.5 hidden md:flex" title="Assigned Analyst">
          <User className="w-3.5 h-3.5 text-graphite-400" />
          <span className="text-slate-300">{analyst}</span>
        </div>

        <div className="flex items-center space-x-1.5" title="Investigation Created Time">
          <Calendar className="w-3.5 h-3.5 text-graphite-400" />
          <span className="text-slate-300">{new Date(timestamp).toLocaleString()}</span>
        </div>

        {onExportReport && (
          <button
            onClick={onExportReport}
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-graphite-950 font-bold rounded font-sans text-xs transition cursor-pointer shadow-xs"
          >
            <FileDown className="w-3.5 h-3.5" />
            <span>Export Report</span>
          </button>
        )}
      </div>
    </div>
  );
};
