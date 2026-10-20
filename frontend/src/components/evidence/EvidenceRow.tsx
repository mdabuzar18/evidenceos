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
      className={`p-3 border-b border-stone-200 cursor-pointer transition-all duration-150 ${
        isSelected
          ? 'bg-amber-50/60 border-l-4 border-l-stone-900 border-b-stone-300'
          : 'bg-white hover:bg-stone-50 border-l-4 border-l-transparent'
      }`}
    >
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-2 font-mono text-xs">
          <Icon className={`w-3.5 h-3.5 ${isSelected ? 'text-stone-900' : 'text-stone-500'}`} />
          <span className="font-bold text-stone-900">{evidence.evidence_uid}</span>
          <span className="text-[10px] text-stone-400">|</span>
          <span className="text-[11px] text-stone-500">{new Date(evidence.timestamp).toLocaleTimeString()}</span>
        </div>

        <ChevronRight className={`w-3.5 h-3.5 ${isSelected ? 'text-stone-900' : 'text-stone-300'}`} />
      </div>

      <p className="mt-1 text-xs font-medium text-stone-800 line-clamp-1 font-sans">
        {evidence.title}
      </p>

      <p className="mt-0.5 text-[11px] text-stone-500 line-clamp-1 font-mono">
        {evidence.src_ip && evidence.dst_ip ? `${evidence.src_ip} -> ${evidence.dst_ip} [${evidence.protocol || 'TCP'}]` : evidence.summary}
      </p>
    </div>
  );
};
