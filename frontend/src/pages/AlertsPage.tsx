import React, { useState } from 'react';
import {
  ShieldAlert,
  Filter,
  Search,
  ExternalLink,
  ChevronRight,
  Database,
  Hash,
} from 'lucide-react';
import { VerificationStatus } from '../components/evidence/VerificationStatus';

interface AlertItem {
  id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  attack_category: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  confidence: number;
  evidence_uid: string;
  status: 'new' | 'investigating' | 'closed';
  source_dataset: string;
}

export const AlertsPage: React.FC = () => {
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');

  const alerts: AlertItem[] = [
    {
      id: 'alt-001',
      timestamp: '2026-10-20 08:14:22',
      src_ip: '192.168.1.105',
      dst_ip: '10.0.0.1',
      src_port: 48210,
      dst_port: 80,
      protocol: 'TCP',
      attack_category: 'DDoS Volume Surge',
      severity: 'high',
      confidence: 0.96,
      evidence_uid: 'EVD-001',
      status: 'investigating',
      source_dataset: 'CICIDS2017 Sample',
    },
    {
      id: 'alt-002',
      timestamp: '2026-10-20 08:14:25',
      src_ip: '192.168.1.105',
      dst_ip: '10.0.0.1',
      src_port: 48211,
      dst_port: 80,
      protocol: 'TCP',
      attack_category: 'Sequential Port Probing',
      severity: 'high',
      confidence: 0.91,
      evidence_uid: 'EVD-002',
      status: 'investigating',
      source_dataset: 'CICIDS2017 Sample',
    },
    {
      id: 'alt-003',
      timestamp: '2026-10-20 08:14:29',
      src_ip: '192.168.1.105',
      dst_ip: '10.0.0.1',
      src_port: 48212,
      dst_port: 22,
      protocol: 'SSH',
      attack_category: 'Repeated Authentication Failures',
      severity: 'medium',
      confidence: 0.88,
      evidence_uid: 'EVD-003',
      status: 'investigating',
      source_dataset: 'Syslog Auth',
    },
    {
      id: 'alt-004',
      timestamp: '2026-10-20 08:15:02',
      src_ip: '192.168.1.105',
      dst_ip: '198.51.100.44',
      src_port: 52194,
      dst_port: 8080,
      protocol: 'TCP',
      attack_category: 'Periodic Outbound Beaconing',
      severity: 'critical',
      confidence: 0.89,
      evidence_uid: 'EVD-004',
      status: 'new',
      source_dataset: 'CICIDS2017 Sample',
    },
    {
      id: 'alt-005',
      timestamp: '2026-10-20 07:55:12',
      src_ip: '10.0.0.14',
      dst_ip: '10.0.0.1',
      src_port: 51240,
      dst_port: 443,
      protocol: 'TCP',
      attack_category: 'High Data Transfer (Normal TLS)',
      severity: 'low',
      confidence: 0.22,
      evidence_uid: 'EVD-005',
      status: 'closed',
      source_dataset: 'CICIDS2017 Sample',
    },
  ];

  const filteredAlerts = alerts.filter((a) => {
    const matchesSearch =
      !searchTerm.trim() ||
      a.src_ip.includes(searchTerm) ||
      a.dst_ip.includes(searchTerm) ||
      a.attack_category.toLowerCase().includes(searchTerm.toLowerCase()) ||
      a.evidence_uid.toLowerCase().includes(searchTerm.toLowerCase());

    const matchesSeverity = severityFilter === 'all' || a.severity === severityFilter;
    const matchesStatus = statusFilter === 'all' || a.status === statusFilter;

    return matchesSearch && matchesSeverity && matchesStatus;
  });

  return (
    <div className="p-6 md:p-8 space-y-6 max-w-7xl mx-auto font-sans">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-graphite-750">
        <div>
          <span className="text-[10px] font-mono tracking-widest uppercase text-cyan-400 font-bold block">
            EVIDENCEOS WORKBENCH · ALERTS TRIAGE
          </span>
          <h1 className="text-2xl font-serif font-black text-white tracking-tight mt-1">
            Intrusion Alerts & Triage Management
          </h1>
          <p className="text-xs text-graphite-400 mt-1">
            Prioritize events by model confidence, 5-tuple provenance, and verified evidence bindings.
          </p>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-3.5 shadow-xs flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center space-x-3 flex-1 min-w-[280px]">
          <div className="relative flex-1 max-w-md">
            <Search className="w-3.5 h-3.5 text-graphite-400 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search by IP, port, attack category, or evidence UID..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full pl-9 pr-3 py-1.5 bg-graphite-950 border border-graphite-700 rounded text-xs font-mono text-slate-100 placeholder-graphite-500 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="flex items-center space-x-2 text-xs">
            <span className="text-graphite-400 font-medium">Severity:</span>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="px-2 py-1 bg-graphite-950 border border-graphite-700 rounded text-xs text-slate-200"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div className="flex items-center space-x-2 text-xs">
            <span className="text-graphite-400 font-medium">Status:</span>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="px-2 py-1 bg-graphite-950 border border-graphite-700 rounded text-xs text-slate-200"
            >
              <option value="all">All Statuses</option>
              <option value="new">New</option>
              <option value="investigating">Investigating</option>
              <option value="closed">Closed</option>
            </select>
          </div>
        </div>

        <span className="text-xs font-mono text-graphite-400">
          Showing {filteredAlerts.length} of {alerts.length} alerts
        </span>
      </div>

      {/* Alerts Table */}
      <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg shadow-xs overflow-hidden">
        <table className="w-full text-left text-xs font-mono border-collapse">
          <thead className="bg-graphite-850 text-graphite-400 text-[10px] uppercase border-b border-graphite-750">
            <tr>
              <th className="p-3">Alert ID</th>
              <th className="p-3">Timestamp</th>
              <th className="p-3">Observed 5-Tuple</th>
              <th className="p-3">Incident Classification</th>
              <th className="p-3">Severity</th>
              <th className="p-3">Model Score</th>
              <th className="p-3">Evidence Ref</th>
              <th className="p-3">Status</th>
              <th className="p-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-graphite-800 bg-graphite-900">
            {filteredAlerts.map((alt) => (
              <tr key={alt.id} className="hover:bg-graphite-850/60 transition">
                <td className="p-3 font-bold text-cyan-300">{alt.id}</td>
                <td className="p-3 text-graphite-400 whitespace-nowrap">{alt.timestamp}</td>
                <td className="p-3 whitespace-nowrap">
                  <span className="text-slate-200 font-semibold">{alt.src_ip}</span>
                  <span className="text-graphite-500">:{alt.src_port} → </span>
                  <span className="text-slate-200 font-semibold">{alt.dst_ip}</span>
                  <span className="text-graphite-500">:{alt.dst_port} [{alt.protocol}]</span>
                </td>
                <td className="p-3 font-sans font-medium text-slate-200">
                  {alt.attack_category}
                </td>
                <td className="p-3 whitespace-nowrap">
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${
                    alt.severity === 'critical' ? 'bg-vermilion-500/20 text-vermilion-300 border-vermilion-500/40' :
                    alt.severity === 'high' ? 'bg-amber-500/20 text-amber-300 border-amber-500/40' :
                    alt.severity === 'medium' ? 'bg-slate-700 text-slate-300 border-slate-600' :
                    'bg-cyan-500/10 text-cyan-300 border-cyan-500/20'
                  }`}>
                    {alt.severity}
                  </span>
                </td>
                <td className="p-3 whitespace-nowrap font-bold text-cyan-300">
                  {(alt.confidence * 100).toFixed(0)}%
                </td>
                <td className="p-3 whitespace-nowrap">
                  <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 text-[11px] font-bold">
                    {alt.evidence_uid}
                  </span>
                </td>
                <td className="p-3 whitespace-nowrap">
                  <span className="px-2 py-0.5 rounded bg-graphite-800 text-graphite-300 text-[10px] uppercase font-bold border border-graphite-700">
                    {alt.status}
                  </span>
                </td>
                <td className="p-3 text-right whitespace-nowrap">
                  <a
                    href="#investigation"
                    onClick={(e) => {
                      e.preventDefault();
                      window.location.hash = 'investigation';
                    }}
                    className="px-2.5 py-1 bg-cyan-600 hover:bg-cyan-500 text-graphite-950 font-bold rounded text-xs font-sans inline-flex items-center space-x-1 cursor-pointer transition"
                  >
                    <span>Investigate</span>
                    <ChevronRight className="w-3 h-3" />
                  </a>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
