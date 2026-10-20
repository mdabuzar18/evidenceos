import React, { useState } from 'react';
import {
  ListFilter,
  Table as TableIcon,
  GitCommit,
  Network,
  KeyRound,
  ShieldAlert,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import { EvidenceRecordItem } from './EvidenceRow';

export interface TimelineEventItem {
  id: string;
  evidence_uid: string;
  timestamp: string;
  eventType: 'flow' | 'auth' | 'alert' | 'system';
  title: string;
  src_ip?: string;
  dst_ip?: string;
  protocol?: string;
  prediction?: {
    label: string;
    confidence: number;
    isModelPrediction: boolean;
  };
  details: string;
  evidenceRef: EvidenceRecordItem;
}

interface EventTimelineProps {
  events: TimelineEventItem[];
  selectedEvidenceUid: string | null;
  onSelectEvent: (event: TimelineEventItem) => void;
}

export const EventTimeline: React.FC<EventTimelineProps> = ({
  events,
  selectedEvidenceUid,
  onSelectEvent,
}) => {
  const [viewMode, setViewMode] = useState<'timeline' | 'table'>('timeline');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const getMarker = (type: string) => {
    switch (type) {
      case 'auth':
        return {
          icon: KeyRound,
          bg: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
        };
      case 'alert':
        return {
          icon: ShieldAlert,
          bg: 'bg-vermilion-500/20 text-vermilion-300 border-vermilion-500/40',
        };
      default:
        return {
          icon: Network,
          bg: 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40',
        };
    }
  };

  return (
    <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg shadow-sm flex flex-col h-full">
      {/* Control Bar */}
      <div className="p-3.5 border-b border-graphite-700/80 bg-graphite-850 flex items-center justify-between">
        <div>
          <h3 className="text-xs font-serif font-bold text-white uppercase tracking-wider">
            Event Correlation Timeline ({events.length} Events)
          </h3>
          <p className="text-[11px] text-graphite-400 font-sans">
            Chronological reconstruction with observable facts and model predictions clearly distinguished.
          </p>
        </div>

        <div className="flex bg-graphite-800 p-0.5 rounded text-xs font-sans font-medium border border-graphite-700">
          <button
            onClick={() => setViewMode('timeline')}
            className={`flex items-center space-x-1 px-2.5 py-1 rounded cursor-pointer transition ${
              viewMode === 'timeline'
                ? 'bg-cyan-500/20 text-cyan-300 font-bold'
                : 'text-graphite-400 hover:text-white'
            }`}
          >
            <GitCommit className="w-3.5 h-3.5" />
            <span>Timeline</span>
          </button>
          <button
            onClick={() => setViewMode('table')}
            className={`flex items-center space-x-1 px-2.5 py-1 rounded cursor-pointer transition ${
              viewMode === 'table'
                ? 'bg-cyan-500/20 text-cyan-300 font-bold'
                : 'text-graphite-400 hover:text-white'
            }`}
          >
            <TableIcon className="w-3.5 h-3.5" />
            <span>Table</span>
          </button>
        </div>
      </div>

      {/* Content */}
      <div className="flex-1 p-4 overflow-y-auto">
        {events.length === 0 ? (
          <div className="text-center py-12 text-graphite-500">
            <ListFilter className="w-8 h-8 mx-auto text-graphite-600 mb-2" />
            <p className="text-xs font-medium text-slate-300">No Events Correlated</p>
            <p className="text-[11px] text-graphite-400 mt-0.5">
              Select or run an incident investigation to build the timeline sequence.
            </p>
          </div>
        ) : viewMode === 'timeline' ? (
          <div className="relative pl-6 space-y-6 before:absolute before:left-3 before:top-2 before:bottom-2 before:w-0.5 before:bg-graphite-750">
            {events.map((ev) => {
              const marker = getMarker(ev.eventType);
              const Icon = marker.icon;
              const isSelected = selectedEvidenceUid === ev.evidence_uid;
              const isExpanded = expandedId === ev.id;

              return (
                <div
                  key={ev.id}
                  onClick={() => onSelectEvent(ev)}
                  className={`relative cursor-pointer transition p-3 rounded-lg border ${
                    isSelected
                      ? 'bg-cyan-950/40 border-cyan-500/50 shadow-xs ring-1 ring-cyan-500/30'
                      : 'bg-graphite-850 hover:bg-graphite-800 border-graphite-750'
                  }`}
                >
                  {/* Timeline Pin Marker */}
                  <div
                    className={`absolute -left-9 top-3 w-6 h-6 rounded-full border flex items-center justify-center ${marker.bg}`}
                  >
                    <Icon className="w-3 h-3" />
                  </div>

                  {/* Header Row */}
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2 font-mono text-xs">
                      <span className={`font-bold ${isSelected ? 'text-cyan-300' : 'text-slate-200'}`}>{ev.evidence_uid}</span>
                      <span className="text-graphite-600">·</span>
                      <span className="text-graphite-400">
                        {new Date(ev.timestamp).toLocaleTimeString()}
                      </span>
                      {ev.src_ip && (
                        <span className="text-graphite-500 hidden sm:inline">
                          ({ev.src_ip} → {ev.dst_ip} {ev.protocol})
                        </span>
                      )}
                    </div>

                    <div className="flex items-center space-x-2">
                      {ev.prediction && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-500/10 text-cyan-300 border border-cyan-500/30 font-semibold">
                          ML: {ev.prediction.label} ({(ev.prediction.confidence * 100).toFixed(0)}%)
                        </span>
                      )}
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setExpandedId(isExpanded ? null : ev.id);
                        }}
                        className="text-graphite-400 hover:text-white p-0.5 cursor-pointer"
                      >
                        {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>

                  {/* Title & Short Summary */}
                  <p className="mt-1 text-xs font-serif font-bold text-white">
                    {ev.title}
                  </p>
                  <p className="text-xs text-graphite-300 font-sans mt-0.5">
                    {ev.details}
                  </p>

                  {/* Expandable Technical Context */}
                  {isExpanded && (
                    <div className="mt-2.5 pt-2 border-t border-graphite-700 text-xs font-mono bg-graphite-950 p-2.5 rounded">
                      <div className="text-[10px] uppercase font-bold text-graphite-400 mb-1">
                        Correlated Telemetry Details:
                      </div>
                      <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-slate-300">
                        <div>Source IP: <span className="font-bold text-cyan-300">{ev.src_ip || 'N/A'}</span></div>
                        <div>Destination IP: <span className="font-bold text-cyan-300">{ev.dst_ip || 'N/A'}</span></div>
                        <div>Protocol: <span className="font-bold text-cyan-300">{ev.protocol || 'TCP'}</span></div>
                        <div>Event Type: <span className="font-bold text-slate-200">{ev.eventType}</span></div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        ) : (
          /* Table View */
          <div className="border border-graphite-750 rounded overflow-hidden">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-graphite-850 text-graphite-400 text-[10px] uppercase border-b border-graphite-750">
                <tr>
                  <th className="p-2.5">Evidence ID</th>
                  <th className="p-2.5">Timestamp</th>
                  <th className="p-2.5">Type</th>
                  <th className="p-2.5">5-Tuple</th>
                  <th className="p-2.5">Model Score</th>
                  <th className="p-2.5">Event Description</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-graphite-800 bg-graphite-900">
                {events.map((ev) => {
                  const isSelected = selectedEvidenceUid === ev.evidence_uid;
                  return (
                    <tr
                      key={ev.id}
                      onClick={() => onSelectEvent(ev)}
                      className={`cursor-pointer transition ${
                        isSelected ? 'bg-cyan-950/40 text-cyan-200 font-medium' : 'hover:bg-graphite-850 text-slate-300'
                      }`}
                    >
                      <td className="p-2.5 font-bold text-cyan-300">{ev.evidence_uid}</td>
                      <td className="p-2.5 text-graphite-400 whitespace-nowrap">
                        {new Date(ev.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="p-2.5 uppercase text-[10px] text-graphite-400 font-bold">
                        {ev.eventType}
                      </td>
                      <td className="p-2.5 text-slate-300 whitespace-nowrap">
                        {ev.src_ip ? `${ev.src_ip} -> ${ev.dst_ip}` : 'Host System'}
                      </td>
                      <td className="p-2.5 whitespace-nowrap">
                        {ev.prediction ? (
                          <span className="px-1.5 py-0.5 rounded text-[10px] bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-semibold">
                            {ev.prediction.label}
                          </span>
                        ) : (
                          <span className="text-graphite-500">N/A</span>
                        )}
                      </td>
                      <td className="p-2.5 text-slate-200 font-sans text-xs">
                        {ev.title}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
