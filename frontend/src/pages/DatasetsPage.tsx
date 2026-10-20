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
      setSuccessMsg(`Sample benchmark "${sample.name}" loaded successfully.`);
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
          <h2 className="text-base font-bold text-white uppercase tracking-wider flex items-center space-x-2">
            <Database className="w-5 h-5 text-teal-400 drop-shadow-[0_0_8px_rgba(20,184,166,0.8)]" />
            <span>Dataset Management & Schema Profiling</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Ingest network intrusion captures, validate schema integrity, and select target classification labels.
          </p>
        </div>

        {/* Quick Sample Benchmark Loaders */}
        <div className="flex items-center space-x-2.5">
          <button
            onClick={() => handleLoadSample('cicids2017')}
            disabled={actionLoading}
            className="px-3.5 py-2 rounded-xl glass-button-teal text-teal-200 text-xs font-semibold flex items-center space-x-1.5 transition disabled:opacity-50 cursor-pointer shadow-sm"
          >
            <Sparkles className="w-3.5 h-3.5 text-teal-300" />
            <span>Load CICIDS2017 Sample</span>
          </button>
          <button
            onClick={() => handleLoadSample('unsw_nb15')}
            disabled={actionLoading}
            className="px-3.5 py-2 rounded-xl glass-button-blue text-blue-200 text-xs font-semibold flex items-center space-x-1.5 transition disabled:opacity-50 cursor-pointer shadow-sm"
          >
            <Sparkles className="w-3.5 h-3.5 text-blue-300" />
            <span>Load UNSW-NB15 Sample</span>
          </button>
        </div>
      </div>

      {/* Notifications */}
      {error && (
        <div className="p-4 rounded-xl glass-surface border-red-500/40 text-xs text-red-300 flex items-center space-x-2.5 shadow-[0_0_20px_rgba(239,68,68,0.15)]">
          <AlertCircle className="w-4 h-4 text-red-400 shrink-0 drop-shadow-[0_0_6px_rgba(239,68,68,0.8)]" />
          <span>{error}</span>
        </div>
      )}
      {successMsg && (
        <div className="p-4 rounded-xl glass-surface border-emerald-500/40 text-xs text-emerald-300 flex items-center space-x-2.5 shadow-[0_0_20px_rgba(16,185,129,0.15)]">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 drop-shadow-[0_0_6px_rgba(16,185,129,0.8)]" />
          <span>{successMsg}</span>
        </div>
      )}

      {/* Glass Upload Zone */}
      <div className="p-6 rounded-2xl glass-card space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center space-x-2.5 text-xs font-bold uppercase tracking-wider text-slate-200">
            <UploadCloud className="w-4 h-4 text-teal-400 drop-shadow-[0_0_6px_rgba(20,184,166,0.8)]" />
            <span>Upload New CSV Dataset</span>
          </div>
          <span className="text-[11px] text-teal-300/80 font-mono">
            Safety: Chunked stream processing, path sanitization, &lt;100MB
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            type="text"
            placeholder="Custom dataset name (optional)..."
            value={customName}
            onChange={(e) => setCustomName(e.target.value)}
            className="px-3.5 py-2.5 rounded-xl glass-input text-xs text-white placeholder-slate-500 focus:outline-none"
          />
          <input
            type="file"
            accept=".csv"
            ref={fileInputRef}
            onChange={handleFileUpload}
            disabled={actionLoading}
            className="file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-teal-400 file:text-slate-950 hover:file:bg-teal-300 text-xs text-slate-300 cursor-pointer md:col-span-2 p-1 rounded-xl glass-surface border border-white/10"
          />
        </div>
      </div>

      {/* Main Dataset Section */}
      {loading ? (
        <LoadingSpinner message="Scanning dataset repositories..." />
      ) : datasets.length === 0 ? (
        <div className="p-12 rounded-2xl glass-card text-center space-y-3">
          <FileSpreadsheet className="w-12 h-12 text-slate-600 mx-auto" />
          <h3 className="text-sm font-semibold text-slate-200">No Datasets Available</h3>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            Upload your own network flow CSV file or click one of the quick benchmark sample buttons above to load standard CICIDS2017 or UNSW-NB15 records.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Left Column: Dataset List */}
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs text-slate-400 px-1">
              <span className="font-semibold tracking-wider">LOADED DATASETS ({datasets.length})</span>
              <button
                onClick={() => fetchDatasets()}
                className="hover:text-teal-300 flex items-center space-x-1 transition text-[11px]"
              >
                <RefreshCw className="w-3 h-3" />
                <span>Refresh</span>
              </button>
            </div>

            <div className="space-y-2.5 max-h-[600px] overflow-y-auto pr-1">
              {datasets.map((ds) => {
                const isSelected = ds.id === selectedId;
                return (
                  <div
                    key={ds.id}
                    onClick={() => setSelectedId(ds.id)}
                    className={`p-4 rounded-2xl border cursor-pointer transition duration-200 ${
                      isSelected
                        ? 'glass-surface border-teal-400/50 shadow-[0_0_20px_rgba(20,184,166,0.2)] bg-teal-500/[0.08]'
                        : 'glass-card hover:border-white/20'
                    }`}
                  >
                    <div className="flex items-start justify-between">
                      <div className="space-y-1 pr-2">
                        <p className="text-xs font-bold text-white line-clamp-1">
                          {ds.name}
                        </p>
                        <p className="text-[11px] text-slate-400 font-mono">
                          {ds.filename}
                        </p>
                      </div>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDelete(ds.id, ds.name);
                        }}
                        className="p-1.5 rounded-lg hover:bg-red-500/20 text-slate-500 hover:text-red-400 transition"
                        title="Delete Dataset"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>

                    <div className="mt-3.5 grid grid-cols-3 gap-1 pt-2.5 border-t border-white/5 text-[11px] font-mono">
                      <div>
                        <span className="text-slate-500 block text-[10px]">ROWS</span>
                        <span className="text-slate-200 font-semibold">{ds.row_count.toLocaleString()}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block text-[10px]">COLS</span>
                        <span className="text-slate-200 font-semibold">{ds.column_count}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block text-[10px]">SIZE</span>
                        <span className="text-slate-200 font-semibold">{formatBytes(ds.file_size_bytes)}</span>
                      </div>
                    </div>

                    {ds.target_column && (
                      <div className="mt-2.5 text-[10px] text-teal-300 bg-teal-500/15 px-2.5 py-0.5 rounded-full border border-teal-400/30 inline-block font-mono">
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
                <div className="p-6 rounded-2xl glass-card space-y-5">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-white/10">
                    <div>
                      <h3 className="text-sm font-bold text-white">
                        {selectedDataset.name}
                      </h3>
                      <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                        ID: {selectedDataset.id}
                      </p>
                    </div>

                    {/* Target Column Selector */}
                    <div className="flex items-center space-x-2">
                      <span className="text-xs text-slate-300 font-medium">Target Label:</span>
                      <select
                        value={selectedDataset.target_column || ''}
                        onChange={(e) => handleTargetChange(e.target.value)}
                        disabled={actionLoading}
                        className="px-3 py-1.5 rounded-xl glass-input text-xs font-mono text-teal-300 focus:outline-none focus:ring-1 focus:ring-teal-400 cursor-pointer"
                      >
                        {selectedDataset.columns.map((col) => (
                          <option key={col} value={col} className="bg-slate-900 text-slate-200">
                            {col}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  {/* Schema Summary Metrics in Glass Cards */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                    <div className="p-3.5 rounded-xl glass-surface">
                      <span className="text-slate-400 block text-[10px] uppercase font-semibold">Total Records</span>
                      <span className="text-lg font-extrabold font-mono text-white">
                        {selectedDataset.row_count.toLocaleString()}
                      </span>
                    </div>

                    <div className="p-3.5 rounded-xl glass-surface">
                      <span className="text-slate-400 block text-[10px] uppercase font-semibold">Feature Columns</span>
                      <span className="text-lg font-extrabold font-mono text-blue-400 drop-shadow-[0_0_8px_rgba(59,130,246,0.5)]">
                        {selectedDataset.column_count}
                      </span>
                    </div>

                    <div className="p-3.5 rounded-xl glass-surface">
                      <span className="text-slate-400 block text-[10px] uppercase font-semibold">Duplicate Rows</span>
                      <span className="text-lg font-extrabold font-mono text-slate-200">
                        {selectedDataset.duplicate_count}
                      </span>
                    </div>

                    <div className="p-3.5 rounded-xl glass-surface">
                      <span className="text-slate-400 block text-[10px] uppercase font-semibold">Missing Values</span>
                      <span className="text-lg font-extrabold font-mono text-emerald-400 drop-shadow-[0_0_8px_rgba(52,211,153,0.5)]">
                        {Object.values(selectedDataset.missing_values).reduce((a, b) => a + b, 0)}
                      </span>
                    </div>
                  </div>

                  {/* Class Distribution Breakdown */}
                  {selectedDataset.label_distribution && Object.keys(selectedDataset.label_distribution).length > 0 && (
                    <div className="p-4 rounded-xl glass-surface space-y-2.5">
                      <div className="flex items-center space-x-2 text-xs font-bold text-white uppercase tracking-wider">
                        <BarChart3 className="w-3.5 h-3.5 text-teal-400" />
                        <span>Class Distribution for "{selectedDataset.target_column}"</span>
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 font-mono text-xs">
                        {Object.entries(selectedDataset.label_distribution).map(([cls, count]) => (
                          <div key={cls} className="p-2.5 rounded-lg bg-slate-950/40 border border-white/5">
                            <span className="text-slate-400 block text-[10px] truncate">{cls}</span>
                            <span className="font-extrabold text-teal-300 drop-shadow-[0_0_6px_rgba(45,212,191,0.4)]">
                              {count.toLocaleString()}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                {/* 20-Row Preview Table with Glass Styling */}
                <div className="p-6 rounded-2xl glass-card space-y-3.5">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-bold uppercase tracking-wider text-white flex items-center space-x-2">
                      <Layers className="w-4 h-4 text-blue-400" />
                      <span>Dataset Preview (Top 20 Records)</span>
                    </h4>
                    <span className="text-[11px] text-teal-300 font-mono">
                      {previewData ? `${previewData.preview_rows.length} rows loaded` : ''}
                    </span>
                  </div>

                  {previewLoading ? (
                    <LoadingSpinner message="Extracting preview records..." />
                  ) : previewData && previewData.preview_rows.length > 0 ? (
                    <div className="overflow-x-auto max-h-96 rounded-xl border border-white/10 glass-surface">
                      <table className="w-full text-left text-xs font-mono">
                        <thead className="bg-slate-950/70 text-slate-300 sticky top-0 border-b border-white/10 backdrop-blur-md">
                          <tr>
                            <th className="p-3 w-12 text-center text-slate-500">#</th>
                            {previewData.columns.map((col) => (
                              <th
                                key={col}
                                className={`p-3 whitespace-nowrap ${
                                  col === selectedDataset.target_column
                                    ? 'text-teal-300 bg-teal-500/10'
                                    : ''
                                }`}
                              >
                                {col}
                              </th>
                            ))}
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-white/5 bg-transparent">
                          {previewData.preview_rows.map((row, idx) => (
                            <tr key={idx} className="hover:bg-white/[0.04] transition">
                              <td className="p-3 text-center text-slate-500">{idx + 1}</td>
                              {previewData.columns.map((col) => (
                                <td
                                  key={col}
                                  className={`p-3 whitespace-nowrap text-slate-300 ${
                                    col === selectedDataset.target_column
                                      ? 'font-bold text-teal-300 bg-teal-500/5'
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
                    <p className="text-xs text-slate-500">Preview not available.</p>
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
