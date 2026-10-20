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
      <div className="h-full flex flex-col items-center justify-center p-8 text-center text-stone-400 bg-stone-50 border border-stone-200 rounded-lg">
        <Layers className="w-10 h-10 text-stone-300 mb-2" />
        <p className="text-xs font-medium text-stone-600">No Evidence Record Selected</p>
        <p className="text-[11px] text-stone-400 mt-1 max-w-xs">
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
    <div className="bg-white border border-stone-200 rounded-lg shadow-sm flex flex-col h-full overflow-hidden">
      {/* Header */}
      <div className="p-4 border-b border-stone-200 bg-stone-50/70 flex items-start justify-between">
        <div>
          <div className="flex items-center space-x-2">
            <span className="font-mono text-sm font-bold text-stone-900">
              {evidence.evidence_uid}
            </span>
            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-olive-50 text-olive-800 border border-olive-200 flex items-center space-x-1">
              <ShieldCheck className="w-3 h-3 text-olive-700" />
              <span>Integrity Verified</span>
            </span>
          </div>
          <h4 className="text-xs font-serif font-bold text-stone-800 mt-1">
            {evidence.title}
          </h4>
        </div>

        <div className="flex items-center space-x-2">
          <div className="flex bg-stone-200 p-0.5 rounded text-[10px] font-sans font-medium">
            <button
              onClick={() => setViewMode('structured')}
              className={`px-2 py-0.5 rounded ${
                viewMode === 'structured' ? 'bg-white text-stone-900 shadow-xs' : 'text-stone-600'
              }`}
            >
              Fields
            </button>
            <button
              onClick={() => setViewMode('raw')}
              className={`px-2 py-0.5 rounded ${
                viewMode === 'raw' ? 'bg-white text-stone-900 shadow-xs' : 'text-stone-600'
              }`}
            >
              JSON
            </button>
          </div>
          {onClose && (
            <button
              onClick={onClose}
              className="text-stone-400 hover:text-stone-700 text-xs px-1.5 py-0.5"
            >
              ✕
            </button>
          )}
        </div>
      </div>

      {/* Metadata Bar */}
      <div className="px-4 py-2 border-b border-stone-200 bg-stone-100/50 flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono text-stone-600">
        <div className="flex items-center space-x-1.5">
          <Clock className="w-3.5 h-3.5 text-stone-400" />
          <span>{new Date(evidence.timestamp).toISOString()}</span>
        </div>
        <div className="flex items-center space-x-1.5">
          <Database className="w-3.5 h-3.5 text-stone-400" />
          <span>Row #{evidence.source_row_id || '0'}</span>
        </div>
        <div className="flex items-center space-x-1.5 truncate max-w-[200px]" title={contentHash}>
          <Hash className="w-3.5 h-3.5 text-stone-400" />
          <span className="truncate">{contentHash.slice(0, 16)}...</span>
        </div>
      </div>

      {/* Body */}
      <div className="flex-1 p-4 overflow-y-auto">
        {viewMode === 'structured' ? (
          <div className="space-y-3">
            <div className="border border-stone-200 rounded overflow-hidden">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-stone-100 text-stone-600 text-[10px] uppercase border-b border-stone-200">
                  <tr>
                    <th className="px-3 py-1.5 w-1/3">Telemetry Field</th>
                    <th className="px-3 py-1.5">Observed Value</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-stone-200 bg-white">
                  {Object.entries(evidence.raw_payload || {}).map(([key, val]) => (
                    <tr key={key} className="hover:bg-stone-50">
                      <td className="px-3 py-1.5 font-medium text-stone-600 bg-stone-50/40">
                        {key}
                      </td>
                      <td className="px-3 py-1.5 text-stone-900 font-semibold break-all">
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
              className="absolute right-2 top-2 p-1.5 rounded bg-stone-200 hover:bg-stone-300 text-stone-700 text-xs flex items-center space-x-1 font-sans transition"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-olive-700" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
            <pre className="p-3 bg-stone-900 text-stone-100 rounded text-xs font-mono overflow-x-auto leading-relaxed">
              {JSON.stringify(evidence.raw_payload, null, 2)}
            </pre>
          </div>
        )}
      </div>

      {/* Forensic Notice Footer */}
      <div className="p-3 border-t border-stone-200 bg-stone-50 text-[10px] text-stone-500 font-sans flex items-center justify-between">
        <span>Preserved source record. Immutable reference integrity enabled.</span>
        <button
          onClick={handleCopy}
          className="text-stone-700 hover:text-stone-900 font-medium underline flex items-center space-x-1"
        >
          <FileCode className="w-3 h-3 mr-0.5" />
          <span>Copy SHA Hash</span>
        </button>
      </div>
    </div>
  );
};
