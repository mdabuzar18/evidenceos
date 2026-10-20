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
          bg: 'bg-amber-100 text-amber-800 border-amber-300',
        };
      case 'alert':
        return {
          icon: ShieldAlert,
          bg: 'bg-vermilion-100 text-vermilion-800 border-vermilion-300',
        };
      default:
        return {
          icon: Network,
          bg: 'bg-blue-100 text-blue-800 border-blue-300',
        };
    }
  };

  return (
    <div className="bg-white border border-stone-200 rounded-lg shadow-sm flex flex-col h-full">
      {/* Control Bar */}
      <div className="p-3.5 border-b border-stone-200 bg-stone-50 flex items-center justify-between">
        <div>
          <h3 className="text-xs font-serif font-bold text-stone-900 uppercase tracking-wider">
            Event Correlation Timeline ({events.length} Events)
          </h3>
          <p className="text-[11px] text-stone-500 font-sans">
            Chronological reconstruction with observable facts and model predictions clearly distinguished.
          </p>
        </div>

        <div className="flex bg-stone-200 p-0.5 rounded text-xs font-sans font-medium">
          <button
            onClick={() => setViewMode('timeline')}
            className={`flex items-center space-x-1 px-2.5 py-1 rounded cursor-pointer ${
              viewMode === 'timeline'
                ? 'bg-white text-stone-900 shadow-xs'
                : 'text-stone-600 hover:text-stone-900'
            }`}
          >
            <GitCommit className="w-3.5 h-3.5" />
            <span>Timeline</span>
          </button>
          <button
            onClick={() => setViewMode('table')}
            className={`flex items-center space-x-1 px-2.5 py-1 rounded cursor-pointer ${
              viewMode === 'table'
                ? 'bg-white text-stone-900 shadow-xs'
                : 'text-stone-600 hover:text-stone-900'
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
          <div className="text-center py-12 text-stone-400">
            <ListFilter className="w-8 h-8 mx-auto text-stone-300 mb-2" />
            <p className="text-xs font-medium text-stone-600">No Events Correlated</p>
            <p className="text-[11px] text-stone-400 mt-0.5">
              Select or run an incident investigation to build the timeline sequence.
            </p>
          </div>
        ) : viewMode === 'timeline' ? (
          <div className="relative pl-6 space-y-6 before:absolute before:left-3 before:top-2 before:bottom-2 before:w-0.5 before:bg-stone-200">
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
                      ? 'bg-amber-50/70 border-stone-800 shadow-xs ring-1 ring-stone-800'
                      : 'bg-white hover:bg-stone-50 border-stone-200'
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
                      <span className="font-bold text-stone-900">{ev.evidence_uid}</span>
                      <span className="text-stone-400">·</span>
                      <span className="text-stone-600">
                        {new Date(ev.timestamp).toLocaleTimeString()}
                      </span>
                      {ev.src_ip && (
                        <span className="text-stone-500 hidden sm:inline">
                          ({ev.src_ip} → {ev.dst_ip} {ev.protocol})
                        </span>
                      )}
                    </div>

                    <div className="flex items-center space-x-2">
                      {ev.prediction && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-blue-50 text-blue-900 border border-blue-200 font-semibold">
                          ML Prediction: {ev.prediction.label} ({(ev.prediction.confidence * 100).toFixed(0)}%)
                        </span>
                      )}
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setExpandedId(isExpanded ? null : ev.id);
                        }}
                        className="text-stone-400 hover:text-stone-700 p-0.5"
                      >
                        {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>

                  {/* Title & Short Summary */}
                  <p className="mt-1 text-xs font-serif font-bold text-stone-900">
                    {ev.title}
                  </p>
                  <p className="text-xs text-stone-600 font-sans mt-0.5">
                    {ev.details}
                  </p>

                  {/* Expandable Technical Context */}
                  {isExpanded && (
                    <div className="mt-2.5 pt-2 border-t border-stone-200 text-xs font-mono bg-stone-50 p-2.5 rounded">
                      <div className="text-[10px] uppercase font-bold text-stone-500 mb-1">
                        Correlated Telemetry Details:
                      </div>
                      <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-stone-700">
                        <div>Source IP: <span className="font-bold">{ev.src_ip || 'N/A'}</span></div>
                        <div>Destination IP: <span className="font-bold">{ev.dst_ip || 'N/A'}</span></div>
                        <div>Protocol: <span className="font-bold">{ev.protocol || 'TCP'}</span></div>
                        <div>Event Type: <span className="font-bold">{ev.eventType}</span></div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        ) : (
          /* Table View */
          <div className="border border-stone-200 rounded overflow-hidden">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-stone-100 text-stone-700 text-[10px] uppercase border-b border-stone-200">
                <tr>
                  <th className="p-2.5">Evidence ID</th>
                  <th className="p-2.5">Timestamp</th>
                  <th className="p-2.5">Type</th>
                  <th className="p-2.5">5-Tuple</th>
                  <th className="p-2.5">Model Score</th>
                  <th className="p-2.5">Event Description</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-stone-200 bg-white">
                {events.map((ev) => {
                  const isSelected = selectedEvidenceUid === ev.evidence_uid;
                  return (
                    <tr
                      key={ev.id}
                      onClick={() => onSelectEvent(ev)}
                      className={`cursor-pointer transition ${
                        isSelected ? 'bg-amber-50 font-medium' : 'hover:bg-stone-50'
                      }`}
                    >
                      <td className="p-2.5 font-bold text-stone-900">{ev.evidence_uid}</td>
                      <td className="p-2.5 text-stone-600 whitespace-nowrap">
                        {new Date(ev.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="p-2.5 uppercase text-[10px] text-stone-500 font-bold">
                        {ev.eventType}
                      </td>
                      <td className="p-2.5 text-stone-600 whitespace-nowrap">
                        {ev.src_ip ? `${ev.src_ip} -> ${ev.dst_ip}` : 'Host System'}
                      </td>
                      <td className="p-2.5 whitespace-nowrap">
                        {ev.prediction ? (
                          <span className="px-1.5 py-0.5 rounded text-[10px] bg-blue-50 text-blue-900 border border-blue-200 font-semibold">
                            {ev.prediction.label}
                          </span>
                        ) : (
                          <span className="text-stone-400">N/A</span>
                        )}
                      </td>
                      <td className="p-2.5 text-stone-800 font-sans text-xs">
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
