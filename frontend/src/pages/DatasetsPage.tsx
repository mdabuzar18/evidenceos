import React, { useState, useEffect, useRef } from 'react';
import {
  Database,
  Upload,
  FileSpreadsheet,
  Trash2,
  CheckCircle2,
  AlertCircle,
  Sparkles,
  BarChart3,
  Layers,
  RefreshCw,
  Hash,
  Filter,
} from 'lucide-react';
import { DatasetItem, DatasetPreviewData } from '../types';
import { api } from '../services/api';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { DatasetPreviewTable } from '../components/evidence/DatasetPreviewTable';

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
      setSuccessMsg(`Dataset "${created.name}" uploaded and validated successfully.`);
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
    <div className="p-6 md:p-8 space-y-6 max-w-7xl mx-auto font-sans">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-stone-200">
        <div>
          <span className="text-[10px] font-mono tracking-widest uppercase text-stone-500 font-bold block">
            EVIDENCEOS WORKBENCH · DATASETS
          </span>
          <h1 className="text-2xl font-serif font-extrabold text-stone-900 tracking-tight mt-1">
            Telemetry Dataset Ingestion & Profiling
          </h1>
          <p className="text-xs text-stone-600 mt-1">
            Ingest network packet flows and authentication records, inspect column schema statistics, and assign classification targets.
          </p>
        </div>

        {/* Quick Sample Benchmark Loaders */}
        <div className="flex items-center space-x-2 shrink-0">
          <button
            onClick={() => handleLoadSample('cicids2017')}
            disabled={actionLoading}
            className="px-3 py-1.5 bg-stone-100 hover:bg-stone-200 border border-stone-300 text-stone-800 text-xs font-mono font-medium rounded flex items-center space-x-1.5 transition disabled:opacity-50 cursor-pointer"
          >
            <Sparkles className="w-3.5 h-3.5 text-stone-500" />
            <span>Load CICIDS2017 Benchmark</span>
          </button>
          <button
            onClick={() => handleLoadSample('unsw_nb15')}
            disabled={actionLoading}
            className="px-3 py-1.5 bg-stone-100 hover:bg-stone-200 border border-stone-300 text-stone-800 text-xs font-mono font-medium rounded flex items-center space-x-1.5 transition disabled:opacity-50 cursor-pointer"
          >
            <Sparkles className="w-3.5 h-3.5 text-stone-500" />
            <span>Load UNSW-NB15 Benchmark</span>
          </button>
        </div>
      </div>

      {/* Notifications */}
      {error && (
        <div className="p-3.5 rounded bg-vermilion-50 border border-vermilion-200 text-xs text-vermilion-900 flex items-center space-x-2">
          <AlertCircle className="w-4 h-4 text-vermilion-700 shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {successMsg && (
        <div className="p-3.5 rounded bg-olive-50 border border-olive-200 text-xs text-olive-900 flex items-center space-x-2">
          <CheckCircle2 className="w-4 h-4 text-olive-700 shrink-0" />
          <span>{successMsg}</span>
        </div>
      )}

      {/* Upload Box */}
      <div className="bg-white border border-stone-200 rounded-lg p-5 shadow-xs space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-serif font-bold text-stone-900 uppercase tracking-wider flex items-center space-x-1.5">
            <Upload className="w-4 h-4 text-stone-700" />
            <span>Upload Network Capture CSV</span>
          </h3>
          <span className="text-[10px] font-mono text-stone-500">
            Chunked ingestion · Memory-capped for MacBook M2 8GB · Max 100 MB
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            type="text"
            placeholder="Custom dataset label (optional)..."
            value={customName}
            onChange={(e) => setCustomName(e.target.value)}
            className="px-3 py-2 bg-stone-50 border border-stone-300 rounded text-xs text-stone-900 placeholder-stone-400 focus:outline-none focus:border-stone-800"
          />
          <input
            type="file"
            accept=".csv"
            ref={fileInputRef}
            onChange={handleFileUpload}
            disabled={actionLoading}
            className="file:mr-3 file:py-1 file:px-3 file:rounded file:border file:border-stone-300 file:text-xs file:font-medium file:bg-stone-100 file:text-stone-800 hover:file:bg-stone-200 text-xs text-stone-600 cursor-pointer md:col-span-2 p-1 rounded bg-stone-50 border border-stone-300"
          />
        </div>
      </div>

      {/* Main Section */}
      {loading ? (
        <LoadingSpinner message="Scanning dataset repositories..." />
      ) : datasets.length === 0 ? (
        <div className="bg-white border border-stone-200 rounded-lg p-12 text-center space-y-2 shadow-xs">
          <FileSpreadsheet className="w-10 h-10 text-stone-400 mx-auto" />
          <h3 className="text-sm font-serif font-bold text-stone-800">No Datasets Available</h3>
          <p className="text-xs text-stone-500 max-w-sm mx-auto">
            Upload your own network flow CSV file or click one of the benchmark buttons above to load standard CICIDS2017 or UNSW-NB15 records.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Left Column: Dataset List (4 of 12 cols) */}
          <div className="lg:col-span-4 space-y-3">
            <div className="flex items-center justify-between text-xs font-mono text-stone-500 px-1">
              <span>REPOSITORY CATALOG ({datasets.length})</span>
              <button
                onClick={() => fetchDatasets()}
                className="hover:text-stone-800 flex items-center space-x-1"
              >
                <RefreshCw className="w-3 h-3" />
                <span>Refresh</span>
              </button>
            </div>

            <div className="space-y-2 max-h-[620px] overflow-y-auto pr-1">
              {datasets.map((ds) => {
                const isSelected = ds.id === selectedId;
                return (
                  <div
                    key={ds.id}
                    onClick={() => setSelectedId(ds.id)}
                    className={`p-3.5 rounded-lg border cursor-pointer transition ${
                      isSelected
                        ? 'bg-amber-50/60 border-stone-800 shadow-xs'
                        : 'bg-white hover:bg-stone-50 border-stone-200'
                    }`}
                  >
                    <div className="flex items-start justify-between">
                      <div className="space-y-0.5 pr-2">
                        <p className="text-xs font-serif font-bold text-stone-900 line-clamp-1">
                          {ds.name}
                        </p>
                        <p className="text-[11px] text-stone-500 font-mono">
                          {ds.filename}
                        </p>
                      </div>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDelete(ds.id, ds.name);
                        }}
                        className="p-1 rounded hover:bg-vermilion-50 text-stone-400 hover:text-vermilion-700 transition"
                        title="Delete Dataset"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>

                    <div className="mt-3 grid grid-cols-3 gap-1 pt-2 border-t border-stone-200 text-[11px] font-mono">
                      <div>
                        <span className="text-stone-400 block text-[9px]">ROWS</span>
                        <span className="text-stone-800 font-semibold">{ds.row_count.toLocaleString()}</span>
                      </div>
                      <div>
                        <span className="text-stone-400 block text-[9px]">COLS</span>
                        <span className="text-stone-800 font-semibold">{ds.column_count}</span>
                      </div>
                      <div>
                        <span className="text-stone-400 block text-[9px]">SIZE</span>
                        <span className="text-stone-800 font-semibold">{formatBytes(ds.file_size_bytes)}</span>
                      </div>
                    </div>

                    {ds.target_column && (
                      <div className="mt-2 text-[10px] text-stone-800 bg-stone-100 px-2 py-0.5 rounded border border-stone-200 inline-block font-mono">
                        Target: <strong>{ds.target_column}</strong>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Right Column: Dataset Details & 20-Row Preview (8 of 12 cols) */}
          <div className="lg:col-span-8 space-y-5">
            {selectedDataset && (
              <>
                {/* Summary Metadata & Target Selector */}
                <div className="bg-white border border-stone-200 rounded-lg p-5 shadow-xs space-y-4">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-stone-200">
                    <div>
                      <h3 className="text-base font-serif font-bold text-stone-900">
                        {selectedDataset.name}
                      </h3>
                      <p className="text-[11px] text-stone-500 font-mono">
                        Dataset UID: {selectedDataset.id}
                      </p>
                    </div>

                    {/* Target Selector */}
                    <div className="flex items-center space-x-2">
                      <span className="text-xs text-stone-600 font-medium">Target Label:</span>
                      <select
                        value={selectedDataset.target_column || ''}
                        onChange={(e) => handleTargetChange(e.target.value)}
                        disabled={actionLoading}
                        className="px-2.5 py-1 bg-stone-50 border border-stone-300 rounded text-xs font-mono text-stone-900 focus:outline-none focus:border-stone-800 cursor-pointer"
                      >
                        {selectedDataset.columns.map((col) => (
                          <option key={col} value={col}>
                            {col}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  {/* Metrics Tiles */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
                    <div className="p-3 rounded bg-stone-50 border border-stone-200">
                      <span className="text-stone-400 block text-[9px] uppercase font-sans">Total Records</span>
                      <span className="text-base font-bold text-stone-900">
                        {selectedDataset.row_count.toLocaleString()}
                      </span>
                    </div>

                    <div className="p-3 rounded bg-stone-50 border border-stone-200">
                      <span className="text-stone-400 block text-[9px] uppercase font-sans">Feature Columns</span>
                      <span className="text-base font-bold text-stone-900">
                        {selectedDataset.column_count}
                      </span>
                    </div>

                    <div className="p-3 rounded bg-stone-50 border border-stone-200">
                      <span className="text-stone-400 block text-[9px] uppercase font-sans">Duplicate Rows</span>
                      <span className="text-base font-bold text-stone-900">
                        {selectedDataset.duplicate_count}
                      </span>
                    </div>

                    <div className="p-3 rounded bg-stone-50 border border-stone-200">
                      <span className="text-stone-400 block text-[9px] uppercase font-sans">Missing Values</span>
                      <span className="text-base font-bold text-olive-800">
                        {Object.values(selectedDataset.missing_values).reduce((a, b) => a + b, 0)}
                      </span>
                    </div>
                  </div>

                  {/* Class Distribution Table */}
                  {selectedDataset.label_distribution && Object.keys(selectedDataset.label_distribution).length > 0 && (
                    <div className="space-y-2">
                      <div className="flex items-center space-x-1.5 text-xs font-serif font-bold text-stone-900 uppercase tracking-wider">
                        <BarChart3 className="w-3.5 h-3.5 text-stone-700" />
                        <span>Class Distribution for "{selectedDataset.target_column}"</span>
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 font-mono text-xs">
                        {Object.entries(selectedDataset.label_distribution).map(([cls, count]) => (
                          <div key={cls} className="p-2.5 rounded bg-stone-50 border border-stone-200">
                            <span className="text-stone-500 block text-[10px] truncate">{cls}</span>
                            <span className="font-bold text-stone-900">{count.toLocaleString()}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                {/* 20-Row Preview Table using DatasetPreviewTable Component */}
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-serif font-bold uppercase tracking-wider text-stone-900 flex items-center space-x-1.5">
                      <Layers className="w-4 h-4 text-stone-700" />
                      <span>Telemetry Record Inspector (20-Row Sample)</span>
                    </h4>
                    <span className="text-[11px] text-stone-500 font-mono">
                      {previewData ? `${previewData.preview_rows.length} rows loaded` : ''}
                    </span>
                  </div>

                  {previewLoading ? (
                    <LoadingSpinner message="Extracting record sample..." />
                  ) : previewData ? (
                    <DatasetPreviewTable
                      columns={previewData.columns}
                      rows={previewData.preview_rows}
                      targetColumn={selectedDataset.target_column}
                      dataTypes={selectedDataset.data_types}
                    />
                  ) : (
                    <div className="p-6 bg-white border border-stone-200 rounded text-center text-xs text-stone-400">
                      Preview not loaded.
                    </div>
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
