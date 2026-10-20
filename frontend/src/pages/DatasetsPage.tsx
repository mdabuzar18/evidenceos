import React from 'react';
import { Database, UploadCloud } from 'lucide-react';

export const DatasetsPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-soc-textPrimary uppercase tracking-wider flex items-center space-x-2">
            <Database className="w-5 h-5 text-soc-accentTeal" />
            <span>Dataset Management & Ingestion</span>
          </h2>
          <p className="text-xs text-soc-textSecondary mt-0.5">
            Upload CSV datasets (e.g. CICIDS2017, UNSW-NB15), inspect schema statistics, and validate partitions.
          </p>
        </div>
      </div>

      <div className="p-8 rounded-xl bg-soc-card border-2 border-dashed border-soc-border hover:border-soc-accentTeal/50 transition text-center space-y-3 cursor-pointer">
        <UploadCloud className="w-10 h-10 text-soc-accentTeal mx-auto" />
        <h3 className="text-sm font-semibold text-soc-textPrimary">Upload Network Security Dataset (CSV)</h3>
        <p className="text-xs text-soc-textSecondary max-w-md mx-auto">
          Drag and drop or click to upload. Validates row counts, feature data types, missing values, and target labels.
        </p>
        <span className="inline-block text-[11px] px-2.5 py-1 rounded bg-soc-surface text-soc-textMuted font-mono">
          Chunked processing enabled for memory efficiency (8GB Mac M2 optimized)
        </span>
      </div>
    </div>
  );
};
