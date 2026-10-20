import React, { useState, useEffect, useRef } from 'react';
import {
  Database,
  UploadCloud,
  FileSpreadsheet,
  Trash2,
  CheckCircle2,
  AlertCircle,
  Sparkles,
  BarChart3,
  Layers,
  RefreshCw,
} from 'lucide-react';
import { DatasetItem, DatasetPreviewData } from '../types';
import { api } from '../services/api';
import { LoadingSpinner } from '../components/common/LoadingSpinner';

export const DatasetsPage: React.FC = () => {
  const [datasets, setDatasets] = useState<DatasetItem[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [previewData, setPreviewData] = useState<DatasetPreviewData | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [previewLoading, setPreviewLoading] = useState<boolean>(false);
  const [actionLoading, setActionLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  // File upload state
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [customName, setCustomName] = useState<string>('');

  const fetchDatasets = async (selectLatest: boolean = false) => {
    try {
      setLoading(true);
      setError(null);
      const list = await api.getDatasets();
      setDatasets(list);
      if (list.length > 0) {
        const targetId = selectLatest ? list[0].id : (selectedId && list.some(d => d.id === selectedId) ? selectedId : list[0].id);
        setSelectedId(targetId);
      } else {
        setSelectedId(null);
        setPreviewData(null);
      }
    } catch (err: any) {
      setError(err?.message || 'Failed to load datasets.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDatasets();
  }, []);

  const selectedDataset = datasets.find((d) => d.id === selectedId) || null;

  useEffect(() => {
    if (!selectedId) {
      setPreviewData(null);
      return;
    }
    const fetchPreview = async () => {
      try {
        setPreviewLoading(true);
        const prev = await api.getDatasetPreview(selectedId, 20);
        setPreviewData(prev);
      } catch (err: any) {
        console.error('Failed to load dataset preview:', err);
      } finally {
        setPreviewLoading(false);
      }
    };
    fetchPreview();
  }, [selectedId]);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    try {
      setActionLoading(true);
      setError(null);
      setSuccessMsg(null);
      const created = await api.uploadDataset(file, customName || undefined);
      setSuccessMsg(`Dataset "${created.name}" uploaded and validated successfully!`);
      setCustomName('');
      if (fileInputRef.current) fileInputRef.current.value = '';
      await fetchDatasets(true);
    } catch (err: any) {
      setError(err?.message || 'Failed to upload dataset.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleLoadSample = async (sampleType: 'cicids2017' | 'unsw_nb15') => {
    try {
      setActionLoading(true);
      setError(null);
      setSuccessMsg(null);
      const sample = await api.loadSampleDataset(sampleType);
      setSuccessMsg(`Sample dataset "${sample.name}" loaded successfully.`);
      await fetchDatasets(true);
    } catch (err: any) {
      setError(err?.message || 'Failed to load sample dataset.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleTargetChange = async (newTarget: string) => {
    if (!selectedId) return;
    try {
      setActionLoading(true);
      const updated = await api.updateTargetColumn(selectedId, newTarget);
      setDatasets((prev) => prev.map((d) => (d.id === updated.id ? updated : d)));
      setSuccessMsg(`Target column updated to "${newTarget}". Class distribution recalculated.`);
    } catch (err: any) {
      setError(err?.message || 'Failed to update target column.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleDelete = async (id: string, name: string) => {
    if (!window.confirm(`Are you sure you want to delete dataset "${name}"?`)) return;
    try {
      setActionLoading(true);
      await api.deleteDataset(id);
      setSuccessMsg(`Dataset "${name}" deleted.`);
      await fetchDatasets();
    } catch (err: any) {
      setError(err?.message || 'Failed to delete dataset.');
    } finally {
      setActionLoading(false);
    }
  };

  const formatBytes = (bytes: number) => {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-soc-textPrimary uppercase tracking-wider flex items-center space-x-2">
            <Database className="w-5 h-5 text-soc-accentTeal" />
            <span>Dataset Management & Schema Profiling</span>
          </h2>
          <p className="text-xs text-soc-textSecondary mt-0.5">
            Ingest network intrusion captures, validate schema integrity, and select target classification labels.
          </p>
        </div>

        {/* Quick Sample Benchmark Loaders */}
        <div className="flex items-center space-x-2.5">
          <button
            onClick={() => handleLoadSample('cicids2017')}
            disabled={actionLoading}
            className="px-3 py-1.5 rounded-lg bg-soc-accentTeal/10 hover:bg-soc-accentTeal/20 border border-soc-accentTeal/30 text-soc-accentTeal text-xs font-semibold flex items-center space-x-1.5 transition disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Load CICIDS2017 Sample</span>
          </button>
          <button
            onClick={() => handleLoadSample('unsw_nb15')}
            disabled={actionLoading}
            className="px-3 py-1.5 rounded-lg bg-soc-accentBlue/10 hover:bg-soc-accentBlue/20 border border-soc-accentBlue/30 text-soc-accentBlue text-xs font-semibold flex items-center space-x-1.5 transition disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Load UNSW-NB15 Sample</span>
          </button>
        </div>
      </div>

      {/* Alerts / Notifications */}
      {error && (
        <div className="p-3.5 rounded-lg bg-red-500/10 border border-red-500/30 flex items-center space-x-2 text-xs text-red-400">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {successMsg && (
        <div className="p-3.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex items-center space-x-2 text-xs text-emerald-400">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{successMsg}</span>
        </div>
      )}

      {/* Upload Zone */}
      <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center space-x-2 text-xs font-semibold uppercase tracking-wider text-soc-textPrimary">
            <UploadCloud className="w-4 h-4 text-soc-accentTeal" />
            <span>Upload New CSV Dataset</span>
          </div>
          <span className="text-[11px] text-soc-textMuted font-mono">
            Safety: Chunked stream processing, path traversal protection, &lt;100MB
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            type="text"
            placeholder="Custom dataset name (optional)..."
            value={customName}
            onChange={(e) => setCustomName(e.target.value)}
            className="px-3 py-2 rounded-lg bg-soc-surface border border-soc-border text-xs text-soc-textPrimary placeholder-soc-textMuted focus:outline-none focus:border-soc-accentTeal"
          />
          <input
            type="file"
            accept=".csv"
            ref={fileInputRef}
            onChange={handleFileUpload}
            disabled={actionLoading}
            className="file:mr-3 file:py-1.5 file:px-3 file:rounded-md file:border-0 file:text-xs file:font-semibold file:bg-soc-accentTeal file:text-black hover:file:bg-teal-400 text-xs text-soc-textSecondary cursor-pointer md:col-span-2 p-1 rounded-lg bg-soc-surface border border-soc-border"
          />
        </div>
      </div>

      {/* Main Dataset Section */}
      {loading ? (
        <LoadingSpinner message="Loading dataset catalog..." />
      ) : datasets.length === 0 ? (
        <div className="p-12 rounded-xl bg-soc-card border border-soc-border text-center space-y-3">
          <FileSpreadsheet className="w-12 h-12 text-soc-textMuted mx-auto" />
          <h3 className="text-sm font-semibold text-soc-textPrimary">No Datasets Available</h3>
          <p className="text-xs text-soc-textSecondary max-w-md mx-auto">
            Upload your own network flow CSV file or click one of the quick benchmark sample buttons above to load standard CICIDS2017 or UNSW-NB15 records.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Left Column: Dataset List */}
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs text-soc-textMuted px-1">
              <span>AVAILABLE DATASETS ({datasets.length})</span>
              <button
                onClick={() => fetchDatasets()}
                className="hover:text-soc-accentTeal flex items-center space-x-1"
              >
                <RefreshCw className="w-3 h-3" />
                <span>Refresh</span>
              </button>
            </div>

            <div className="space-y-2 max-h-[600px] overflow-y-auto pr-1">
              {datasets.map((ds) => {
                const isSelected = ds.id === selectedId;
                return (
                  <div
                    key={ds.id}
                    onClick={() => setSelectedId(ds.id)}
                    className={`p-3.5 rounded-xl border cursor-pointer transition ${
                      isSelected
                        ? 'bg-soc-surface border-soc-accentTeal/50 shadow-md'
                        : 'bg-soc-card border-soc-border hover:border-soc-borderHighlight'
                    }`}
                  >
                    <div className="flex items-start justify-between">
                      <div className="space-y-1 pr-2">
                        <p className="text-xs font-semibold text-soc-textPrimary line-clamp-1">
                          {ds.name}
                        </p>
                        <p className="text-[11px] text-soc-textMuted font-mono">
                          {ds.filename}
                        </p>
                      </div>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDelete(ds.id, ds.name);
                        }}
                        className="p-1.5 rounded hover:bg-red-500/20 text-soc-textMuted hover:text-red-400 transition"
                        title="Delete Dataset"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>

                    <div className="mt-3 grid grid-cols-3 gap-1 pt-2 border-t border-soc-border text-[11px] font-mono">
                      <div>
                        <span className="text-soc-textMuted block text-[10px]">ROWS</span>
                        <span className="text-soc-textPrimary">{ds.row_count.toLocaleString()}</span>
                      </div>
                      <div>
                        <span className="text-soc-textMuted block text-[10px]">COLS</span>
                        <span className="text-soc-textPrimary">{ds.column_count}</span>
                      </div>
                      <div>
                        <span className="text-soc-textMuted block text-[10px]">SIZE</span>
                        <span className="text-soc-textPrimary">{formatBytes(ds.file_size_bytes)}</span>
                      </div>
                    </div>

                    {ds.target_column && (
                      <div className="mt-2 text-[10px] text-soc-accentTeal bg-soc-accentTeal/10 px-2 py-0.5 rounded border border-soc-accentTeal/20 inline-block font-mono">
                        Target: {ds.target_column}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Right Column: Dataset Details, Target Configuration & Preview */}
          <div className="lg:col-span-2 space-y-6">
            {selectedDataset && (
              <>
                {/* Overview Card & Target Column Selector */}
                <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-4">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-soc-border">
                    <div>
                      <h3 className="text-sm font-bold text-soc-textPrimary">
                        {selectedDataset.name}
                      </h3>
                      <p className="text-[11px] text-soc-textMuted font-mono">
                        ID: {selectedDataset.id}
                      </p>
                    </div>

                    {/* Target Column Selector */}
                    <div className="flex items-center space-x-2">
                      <span className="text-xs text-soc-textSecondary font-medium">Target Label:</span>
                      <select
                        value={selectedDataset.target_column || ''}
                        onChange={(e) => handleTargetChange(e.target.value)}
                        disabled={actionLoading}
                        className="px-2.5 py-1 rounded-lg bg-soc-surface border border-soc-accentTeal/40 text-xs font-mono text-soc-accentTeal focus:outline-none focus:ring-1 focus:ring-soc-accentTeal"
                      >
                        {selectedDataset.columns.map((col) => (
                          <option key={col} value={col}>
                            {col}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  {/* Schema Summary Metrics */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                    <div className="p-3 rounded-lg bg-soc-surface border border-soc-border">
                      <span className="text-soc-textMuted block text-[10px] uppercase">Total Records</span>
                      <span className="text-base font-bold font-mono text-soc-textPrimary">
                        {selectedDataset.row_count.toLocaleString()}
                      </span>
                    </div>

                    <div className="p-3 rounded-lg bg-soc-surface border border-soc-border">
                      <span className="text-soc-textMuted block text-[10px] uppercase">Feature Columns</span>
                      <span className="text-base font-bold font-mono text-soc-accentBlue">
                        {selectedDataset.column_count}
                      </span>
                    </div>

                    <div className="p-3 rounded-lg bg-soc-surface border border-soc-border">
                      <span className="text-soc-textMuted block text-[10px] uppercase">Duplicate Rows</span>
                      <span className="text-base font-bold font-mono text-soc-textPrimary">
                        {selectedDataset.duplicate_count}
                      </span>
                    </div>

                    <div className="p-3 rounded-lg bg-soc-surface border border-soc-border">
                      <span className="text-soc-textMuted block text-[10px] uppercase">Missing Values</span>
                      <span className="text-base font-bold font-mono text-emerald-400">
                        {Object.values(selectedDataset.missing_values).reduce((a, b) => a + b, 0)}
                      </span>
                    </div>
                  </div>

                  {/* Class Distribution Breakdown */}
                  {selectedDataset.label_distribution && Object.keys(selectedDataset.label_distribution).length > 0 && (
                    <div className="p-4 rounded-lg bg-soc-surface border border-soc-border space-y-2">
                      <div className="flex items-center space-x-2 text-xs font-semibold text-soc-textPrimary uppercase">
                        <BarChart3 className="w-3.5 h-3.5 text-soc-accentTeal" />
                        <span>Class Distribution for "{selectedDataset.target_column}"</span>
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 font-mono text-xs">
                        {Object.entries(selectedDataset.label_distribution).map(([cls, count]) => (
                          <div key={cls} className="p-2 rounded bg-soc-card border border-soc-border">
                            <span className="text-soc-textMuted block text-[10px] truncate">{cls}</span>
                            <span className="font-bold text-soc-accentTeal">{count.toLocaleString()}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                {/* 20-Row Preview Table */}
                <div className="p-5 rounded-xl bg-soc-card border border-soc-border space-y-3">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-soc-textPrimary flex items-center space-x-2">
                      <Layers className="w-4 h-4 text-soc-accentBlue" />
                      <span>Dataset Preview (First 20 Rows)</span>
                    </h4>
                    <span className="text-[11px] text-soc-textMuted font-mono">
                      {previewData ? `${previewData.preview_rows.length} rows loaded` : ''}
                    </span>
                  </div>

                  {previewLoading ? (
                    <LoadingSpinner message="Extracting preview records..." />
                  ) : previewData && previewData.preview_rows.length > 0 ? (
                    <div className="overflow-x-auto max-h-96 rounded-lg border border-soc-border">
                      <table className="w-full text-left text-xs font-mono">
                        <thead className="bg-soc-surface text-soc-textMuted sticky top-0 border-b border-soc-border">
                          <tr>
                            <th className="p-2.5 w-12 text-center text-soc-textMuted">#</th>
                            {previewData.columns.map((col) => (
                              <th
                                key={col}
                                className={`p-2.5 whitespace-nowrap ${
                                  col === selectedDataset.target_column
                                    ? 'text-soc-accentTeal bg-soc-accentTeal/10'
                                    : ''
                                }`}
                              >
                                {col}
                              </th>
                            ))}
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-soc-border bg-soc-card/50">
                          {previewData.preview_rows.map((row, idx) => (
                            <tr key={idx} className="hover:bg-soc-surface/70 transition">
                              <td className="p-2.5 text-center text-soc-textMuted">{idx + 1}</td>
                              {previewData.columns.map((col) => (
                                <td
                                  key={col}
                                  className={`p-2.5 whitespace-nowrap text-soc-textSecondary ${
                                    col === selectedDataset.target_column
                                      ? 'font-bold text-soc-accentTeal bg-soc-accentTeal/5'
                                      : ''
                                  }`}
                                >
                                  {String(row[col])}
                                </td>
                              ))}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <p className="text-xs text-soc-textMuted">Preview not available.</p>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
