import React from 'react';
import { Network, KeyRound, ShieldAlert, FileText, ChevronRight } from 'lucide-react';

export interface EvidenceRecordItem {
  id: string;
  evidence_uid: string;
  source_dataset_id?: string;
  source_row_id?: string;
  timestamp: string;
  type?: 'network_flow' | 'auth_log' | 'system_event' | 'alert_signal';
  title: string;
  summary: string;
  src_ip?: string;
  dst_ip?: string;
  protocol?: string;
  raw_payload: Record<string, any>;
  content_hash?: string;
}

interface EvidenceRowProps {
  evidence: EvidenceRecordItem;
  isSelected: boolean;
  onSelect: (item: EvidenceRecordItem) => void;
}

export const EvidenceRow: React.FC<EvidenceRowProps> = ({
  evidence,
  isSelected,
  onSelect,
}) => {
  const typeIcons = {
    network_flow: Network,
    auth_log: KeyRound,
    system_event: FileText,
    alert_signal: ShieldAlert,
  };

  const Icon = typeIcons[evidence.type || 'network_flow'] || Network;

  return (
    <div
      onClick={() => onSelect(evidence)}
      className={`p-3 border-b border-graphite-800/80 cursor-pointer transition-all duration-150 ${
        isSelected
          ? 'bg-cyan-950/30 border-l-4 border-l-cyan-400 border-b-graphite-700'
          : 'bg-graphite-900 hover:bg-graphite-850 border-l-4 border-l-transparent'
      }`}
    >
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-2 font-mono text-xs">
          <Icon className={`w-3.5 h-3.5 ${isSelected ? 'text-cyan-400' : 'text-graphite-400'}`} />
          <span className={`font-bold ${isSelected ? 'text-cyan-300' : 'text-slate-200'}`}>
            {evidence.evidence_uid}
          </span>
          <span className="text-[10px] text-graphite-600">|</span>
          <span className="text-[11px] text-graphite-400">{new Date(evidence.timestamp).toLocaleTimeString()}</span>
        </div>

        <ChevronRight className={`w-3.5 h-3.5 ${isSelected ? 'text-cyan-400' : 'text-graphite-600'}`} />
      </div>

      <p className={`mt-1 text-xs font-medium line-clamp-1 font-sans ${isSelected ? 'text-slate-100' : 'text-slate-300'}`}>
        {evidence.title}
      </p>

      <p className="mt-0.5 text-[11px] text-graphite-400 line-clamp-1 font-mono">
        {evidence.src_ip && evidence.dst_ip ? `${evidence.src_ip} -> ${evidence.dst_ip} [${evidence.protocol || 'TCP'}]` : evidence.summary}
      </p>
    </div>
  );
};
