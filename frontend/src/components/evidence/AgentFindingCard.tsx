import React, { useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  ExternalLink,
  AlertTriangle,
  FileCheck,
  CheckCircle2,
  Bot,
  UserCheck,
} from 'lucide-react';
import { VerificationStatus, StatusKind } from './VerificationStatus';
import { ConfidenceIndicator } from './ConfidenceIndicator';

export interface FindingItem {
  id: string;
  finding_uid: string;
  agent_name: string;
  title: string;
  description: string;
  finding_type: 'observed_fact' | 'model_prediction' | 'ai_interpretation' | 'verified_conclusion';
  supporting_evidence_uids: string[];
  confidence?: number;
  verification_status: StatusKind | string;
  contradiction_notes?: string | null;
  reasoning?: string;
  limitations?: string;
}

interface AgentFindingCardProps {
  finding: FindingItem;
  onSelectEvidenceUid?: (uid: string) => void;
}

export const AgentFindingCard: React.FC<AgentFindingCardProps> = ({
  finding,
  onSelectEvidenceUid,
}) => {
  const [expanded, setExpanded] = useState<boolean>(false);

  return (
    <div className="bg-white border border-stone-200 rounded-lg p-3.5 shadow-xs space-y-2.5 transition hover:border-stone-300">
      {/* Header: Agent Name & Finding ID */}
      <div className="flex items-start justify-between gap-2">
        <div className="space-y-0.5">
          <div className="flex items-center space-x-2 font-mono text-[11px]">
            <span className="font-bold text-stone-900 bg-stone-100 px-1.5 py-0.5 rounded border border-stone-200">
              {finding.finding_uid}
            </span>
            <span className="text-stone-400">·</span>
            <span className="text-stone-600 font-semibold">{finding.agent_name}</span>
          </div>
          <h4 className="text-xs font-serif font-bold text-stone-900 leading-snug pt-0.5">
            {finding.title}
          </h4>
        </div>

        <VerificationStatus status={finding.verification_status} size="sm" />
      </div>

      {/* Description */}
      <p className="text-xs text-stone-700 font-sans leading-relaxed">
        {finding.description}
      </p>

      {/* Supporting Evidence References Chips */}
      {finding.supporting_evidence_uids && finding.supporting_evidence_uids.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 pt-1">
          <span className="text-[10px] text-stone-400 uppercase font-mono font-medium">
            Evidence:
          </span>
          {finding.supporting_evidence_uids.map((uid) => (
            <button
              key={uid}
              onClick={() => onSelectEvidenceUid && onSelectEvidenceUid(uid)}
              className="px-2 py-0.5 rounded text-[10px] font-mono bg-blue-50 hover:bg-blue-100 text-blue-900 border border-blue-200 flex items-center space-x-1 cursor-pointer transition"
              title={`View Evidence ${uid}`}
            >
              <span>{uid}</span>
              <ExternalLink className="w-2.5 h-2.5 text-blue-600" />
            </button>
          ))}
        </div>
      )}

      {/* Contradiction Warning Panel */}
      {finding.contradiction_notes && (
        <div className="p-2.5 rounded bg-vermilion-50 border border-vermilion-200 text-xs text-vermilion-900 space-y-1">
          <div className="flex items-center space-x-1.5 font-bold text-[11px] text-vermilion-800">
            <AlertTriangle className="w-3.5 h-3.5 text-vermilion-700" />
            <span>Verification Alert: Contradiction / Data Gap</span>
          </div>
          <p className="text-[11px] text-vermilion-800 leading-normal font-sans">
            {finding.contradiction_notes}
          </p>
        </div>
      )}

      {/* Expandable Reasoning Details */}
      <div className="pt-1 flex items-center justify-between text-xs border-t border-stone-100">
        <button
          onClick={() => setExpanded(!expanded)}
          className="text-stone-500 hover:text-stone-800 flex items-center space-x-1 text-[11px] font-medium"
        >
          <span>{expanded ? 'Hide Reasoning' : 'Inspect Agent Reasoning'}</span>
          {expanded ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
        </button>

        {finding.confidence !== undefined && (
          <span className="text-[10px] font-mono text-stone-500">
            Calibrated Score: <strong className="text-stone-800">{(finding.confidence * 100).toFixed(0)}%</strong>
          </span>
        )}
      </div>

      {expanded && (
        <div className="mt-2 p-3 bg-stone-50 rounded border border-stone-200 text-xs font-mono space-y-2 text-stone-700">
          <div>
            <span className="font-bold text-[10px] uppercase text-stone-500 block">Agent Deductive Reasoning:</span>
            <p className="mt-0.5 text-stone-800 font-sans leading-relaxed">
              {finding.reasoning || 'Deductive correlation performed against ingested flow metrics and verified ground truth.'}
            </p>
          </div>
          {finding.limitations && (
            <div className="pt-1 border-t border-stone-200">
              <span className="font-bold text-[10px] uppercase text-stone-500 block">Investigative Limitations:</span>
              <p className="mt-0.5 text-stone-600 font-sans text-[11px]">
                {finding.limitations}
              </p>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
