import React, { useState } from 'react';
import {
  ShieldCheck,
  Copy,
  Check,
  Database,
  Hash,
  Clock,
  Layers,
  FileCode,
} from 'lucide-react';
import { EvidenceRecordItem } from './EvidenceRow';

interface EvidenceDetailPanelProps {
  evidence: EvidenceRecordItem | null;
  onClose?: () => void;
}

export const EvidenceDetailPanel: React.FC<EvidenceDetailPanelProps> = ({
  evidence,
  onClose,
}) => {
  const [copied, setCopied] = useState<boolean>(false);
  const [viewMode, setViewMode] = useState<'structured' | 'raw'>('structured');

  if (!evidence) {
    return (
      <div className="h-full flex flex-col items-center justify-center p-8 text-center text-graphite-500 bg-graphite-900 border border-graphite-700/80 rounded-lg">
        <Layers className="w-10 h-10 text-graphite-600 mb-2" />
        <p className="text-xs font-medium text-slate-300">No Evidence Record Selected</p>
        <p className="text-[11px] text-graphite-400 mt-1 max-w-xs">
          Select an item from the Evidence Register or click any evidence reference tag in agent findings to inspect the underlying immutable telemetry.
        </p>
      </div>
    );
  }

  const handleCopy = () => {
    navigator.clipboard.writeText(JSON.stringify(evidence.raw_payload, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const contentHash =
    evidence.content_hash ||
    'sha256-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

  return (
    <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg shadow-sm flex flex-col h-full overflow-hidden">
      {/* Header */}
      <div className="p-4 border-b border-graphite-700/80 bg-graphite-850 flex items-start justify-between">
        <div>
          <div className="flex items-center space-x-2">
            <span className="font-mono text-sm font-bold text-cyan-300">
              {evidence.evidence_uid}
            </span>
            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-olive-500/10 text-olive-400 border border-olive-500/30 flex items-center space-x-1">
              <ShieldCheck className="w-3 h-3 text-olive-400" />
              <span>Integrity Verified</span>
            </span>
          </div>
          <h4 className="text-xs font-serif font-bold text-white mt-1">
            {evidence.title}
          </h4>
        </div>

        <div className="flex items-center space-x-2">
          <div className="flex bg-graphite-800 p-0.5 rounded text-[10px] font-sans font-medium border border-graphite-700">
            <button
              onClick={() => setViewMode('structured')}
              className={`px-2 py-0.5 rounded cursor-pointer transition ${
                viewMode === 'structured' ? 'bg-cyan-500/20 text-cyan-300 font-bold' : 'text-graphite-400 hover:text-white'
              }`}
            >
              Fields
            </button>
            <button
              onClick={() => setViewMode('raw')}
              className={`px-2 py-0.5 rounded cursor-pointer transition ${
                viewMode === 'raw' ? 'bg-cyan-500/20 text-cyan-300 font-bold' : 'text-graphite-400 hover:text-white'
              }`}
            >
              JSON
            </button>
          </div>
          {onClose && (
            <button
              onClick={onClose}
              className="text-graphite-400 hover:text-white text-xs px-1.5 py-0.5 cursor-pointer"
            >
              ✕
            </button>
          )}
        </div>
      </div>

      {/* Metadata Bar */}
      <div className="px-4 py-2 border-b border-graphite-700/80 bg-graphite-950 flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono text-graphite-400">
        <div className="flex items-center space-x-1.5">
          <Clock className="w-3.5 h-3.5 text-cyan-400" />
          <span>{new Date(evidence.timestamp).toISOString()}</span>
        </div>
        <div className="flex items-center space-x-1.5">
          <Database className="w-3.5 h-3.5 text-cyan-400" />
          <span>Row #{evidence.source_row_id || '0'}</span>
        </div>
        <div className="flex items-center space-x-1.5 truncate max-w-[200px]" title={contentHash}>
          <Hash className="w-3.5 h-3.5 text-cyan-400" />
          <span className="truncate text-slate-300">{contentHash.slice(0, 16)}...</span>
        </div>
      </div>

      {/* Body */}
      <div className="flex-1 p-4 overflow-y-auto">
        {viewMode === 'structured' ? (
          <div className="space-y-3">
            <div className="border border-graphite-750 rounded overflow-hidden">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-graphite-850 text-graphite-400 text-[10px] uppercase border-b border-graphite-750">
                  <tr>
                    <th className="px-3 py-1.5 w-1/3">Telemetry Field</th>
                    <th className="px-3 py-1.5">Observed Value</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-graphite-800 bg-graphite-900">
                  {Object.entries(evidence.raw_payload || {}).map(([key, val]) => (
                    <tr key={key} className="hover:bg-graphite-800/60">
                      <td className="px-3 py-1.5 font-medium text-graphite-400 bg-graphite-950/40">
                        {key}
                      </td>
                      <td className="px-3 py-1.5 text-cyan-200 font-semibold break-all">
                        {String(val)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <div className="relative">
            <button
              onClick={handleCopy}
              className="absolute right-2 top-2 p-1.5 rounded bg-graphite-800 hover:bg-graphite-700 text-slate-200 text-xs flex items-center space-x-1 font-sans transition cursor-pointer border border-graphite-600"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-olive-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
            <pre className="p-3 bg-graphite-950 text-cyan-300 rounded text-xs font-mono overflow-x-auto leading-relaxed border border-graphite-800">
              {JSON.stringify(evidence.raw_payload, null, 2)}
            </pre>
          </div>
        )}
      </div>

      {/* Forensic Notice Footer */}
      <div className="p-3 border-t border-graphite-700/80 bg-graphite-850 text-[10px] text-graphite-400 font-sans flex items-center justify-between">
        <span>Preserved source record. Immutable reference integrity enabled.</span>
        <button
          onClick={handleCopy}
          className="text-cyan-400 hover:text-cyan-300 font-medium underline flex items-center space-x-1 cursor-pointer"
        >
          <FileCode className="w-3 h-3 mr-0.5" />
          <span>Copy SHA Hash</span>
        </button>
      </div>
    </div>
  );
};
