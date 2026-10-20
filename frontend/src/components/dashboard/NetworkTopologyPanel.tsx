import React, { useState } from 'react';
import {
  Filter,
  Clock,
  Layers,
  ChevronRight,
  ExternalLink,
  ShieldAlert,
} from 'lucide-react';
import { NavTab } from '../layout/Sidebar';

export interface NetworkNode {
  id: string;
  ip: string;
  label: string;
  role: 'attacker' | 'target' | 'external_c2' | 'auth_server' | 'benign';
  x: number;
  y: number;
  riskScore: number;
  flows: number;
  alertCount: number;
  status: 'critical' | 'high' | 'medium' | 'benign';
  services: string[];
}

export interface NetworkLink {
  id: string;
  source: string;
  target: string;
  protocol: string;
  port: number;
  volume: string;
  isSuspicious: boolean;
  severity: 'critical' | 'high' | 'medium' | 'low';
  category: string;
}

interface NetworkTopologyPanelProps {
  onNavigate: (tab: NavTab) => void;
}

export const NetworkTopologyPanel: React.FC<NetworkTopologyPanelProps> = ({ onNavigate }) => {
  const [selectedNodeId, setSelectedNodeId] = useState<string>('node-attacker');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [timeRange, setTimeRange] = useState<string>('1h');

  // Network Topology Nodes with generous non-clipping padding
  const nodes: NetworkNode[] = [
    {
      id: 'node-attacker',
      ip: '192.168.1.105',
      label: 'Compromised Bastion Host',
      role: 'attacker',
      x: 170,
      y: 140,
      riskScore: 94,
      flows: 1420,
      alertCount: 6,
      status: 'critical',
      services: ['Host OS: Ubuntu 22.04', 'Inbound Port: 48210', 'High SYN Burst'],
    },
    {
      id: 'node-target',
      ip: '10.0.0.1',
      label: 'Core Production Gateway / Web',
      role: 'target',
      x: 480,
      y: 100,
      riskScore: 78,
      flows: 4890,
      alertCount: 4,
      status: 'high',
      services: ['NGINX Reverse Proxy', 'Port 80 (HTTP)', 'Port 443 (TLS)'],
    },
    {
      id: 'node-auth',
      ip: '10.0.0.2',
      label: 'Authentication & Directory Node',
      role: 'auth_server',
      x: 480,
      y: 250,
      riskScore: 65,
      flows: 380,
      alertCount: 3,
      status: 'medium',
      services: ['OpenSSH 8.9p1 (Port 22)', 'PAM Auth Facility', 'Active Syslog'],
    },
    {
      id: 'node-c2',
      ip: '198.51.100.44',
      label: 'Suspected Remote C2 Controller',
      role: 'external_c2',
      x: 780,
      y: 180,
      riskScore: 92,
      flows: 84,
      alertCount: 2,
      status: 'critical',
      services: ['Unregistered Remote Host', 'Port 8080 (Custom HTTP)', 'Intermittent Keepalive'],
    },
    {
      id: 'node-benign',
      ip: '10.0.0.14',
      label: 'Corporate Client Subnet Host',
      role: 'benign',
      x: 170,
      y: 300,
      riskScore: 12,
      flows: 610,
      alertCount: 0,
      status: 'benign',
      services: ['Windows 11 Workstation', 'Standard TLS Sessions'],
    },
  ];

  // Network Links
  const links: NetworkLink[] = [
    {
      id: 'link-1',
      source: 'node-attacker',
      target: 'node-target',
      protocol: 'TCP SYN',
      port: 80,
      volume: '14.5 KB / 250ms',
      isSuspicious: true,
      severity: 'high',
      category: 'DDoS / PortScan',
    },
    {
      id: 'link-2',
      source: 'node-attacker',
      target: 'node-auth',
      protocol: 'SSH',
      port: 22,
      volume: '4 Failed Attempts',
      isSuspicious: true,
      severity: 'medium',
      category: 'Brute-Force',
    },
    {
      id: 'link-3',
      source: 'node-target',
      target: 'node-c2',
      protocol: 'TCP / HTTP',
      port: 8080,
      volume: 'Periodic Keepalive (85ms)',
      isSuspicious: true,
      severity: 'critical',
      category: 'C2 Beaconing',
    },
    {
      id: 'link-4',
      source: 'node-benign',
      target: 'node-auth',
      protocol: 'LDAP / TLS',
      port: 636,
      volume: '84 KB (Normal)',
      isSuspicious: false,
      severity: 'low',
      category: 'Auth Session',
    },
  ];

  const selectedNode = nodes.find((n) => n.id === selectedNodeId) || nodes[0];

  const filteredLinks = links.filter((l) => {
    if (severityFilter !== 'all' && l.severity !== severityFilter) return false;
    if (categoryFilter !== 'all' && !l.category.toLowerCase().includes(categoryFilter.toLowerCase())) return false;
    return true;
  });

  return (
    <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg overflow-hidden shadow-lg w-full">
      {/* Topology Toolbar */}
      <div className="p-4 bg-graphite-850 border-b border-graphite-700/80 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex items-center space-x-3">
          <div className="w-2.5 h-2.5 rounded-full bg-cyan-500 animate-ping" />
          <div>
            <h2 className="font-serif font-bold text-white text-sm">
              Interactive Threat Activity Topology
            </h2>
            <span className="text-[11px] text-graphite-400 font-mono">
              Click any network entity to inspect associated flow telemetry and ground-truth telemetry
            </span>
          </div>
        </div>

        {/* Filters */}
        <div className="flex items-center space-x-2 text-xs font-sans">
          <div className="flex items-center space-x-1 bg-graphite-800 px-2.5 py-1 rounded border border-graphite-700">
            <Filter className="w-3 h-3 text-graphite-400" />
            <span className="text-graphite-400 text-[11px]">Severity:</span>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="bg-transparent text-slate-200 text-xs focus:outline-none cursor-pointer"
            >
              <option value="all" className="bg-graphite-900">All</option>
              <option value="critical" className="bg-graphite-900">Critical</option>
              <option value="high" className="bg-graphite-900">High</option>
              <option value="medium" className="bg-graphite-900">Medium</option>
              <option value="low" className="bg-graphite-900">Low</option>
            </select>
          </div>

          <div className="flex items-center space-x-1 bg-graphite-800 px-2.5 py-1 rounded border border-graphite-700">
            <span className="text-graphite-400 text-[11px]">Category:</span>
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="bg-transparent text-slate-200 text-xs focus:outline-none cursor-pointer"
            >
              <option value="all" className="bg-graphite-900">All Categories</option>
              <option value="ddos" className="bg-graphite-900">DDoS / PortScan</option>
              <option value="brute" className="bg-graphite-900">Brute-Force</option>
              <option value="c2" className="bg-graphite-900">C2 Beaconing</option>
            </select>
          </div>

          <div className="flex items-center space-x-1 bg-graphite-800 px-2.5 py-1 rounded border border-graphite-700 text-slate-300">
            <Clock className="w-3 h-3 text-cyan-400" />
            <span>{timeRange}</span>
          </div>
        </div>
      </div>

      {/* SVG Canvas & Node Inspector Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 min-h-[420px]">
        {/* Interactive SVG Topology (8 of 12 cols) */}
        <div className="lg:col-span-8 bg-graphite-950 p-4 relative overflow-hidden flex items-center justify-center border-b lg:border-b-0 lg:border-r border-graphite-700/80">
          <div className="absolute inset-0 tactical-grid opacity-30 pointer-events-none" />

          <div className="w-full overflow-x-auto flex items-center justify-center">
            <svg viewBox="0 0 940 420" className="w-full h-auto min-w-[640px] max-h-[460px] select-none" preserveAspectRatio="xMidYMid meet">
              {/* Connection Lines & Directional Flows */}
              {filteredLinks.map((link) => {
                const srcNode = nodes.find((n) => n.id === link.source);
                const tgtNode = nodes.find((n) => n.id === link.target);
                if (!srcNode || !tgtNode) return null;

                const isSelected =
                  srcNode.id === selectedNodeId || tgtNode.id === selectedNodeId;

                const strokeColor =
                  link.severity === 'critical'
                    ? '#ef4444'
                    : link.severity === 'high'
                    ? '#f59e0b'
                    : link.severity === 'medium'
                    ? '#eab308'
                    : '#06b6d4';

                // Midpoint for non-colliding label position
                const midX = (srcNode.x + tgtNode.x) / 2;
                const midY = (srcNode.y + tgtNode.y) / 2 - 12;

                return (
                  <g key={link.id} className="cursor-pointer">
                    {/* Underlying Glow Path */}
                    {link.isSuspicious && (
                      <line
                        x1={srcNode.x}
                        y1={srcNode.y}
                        x2={tgtNode.x}
                        y2={tgtNode.y}
                        stroke={strokeColor}
                        strokeWidth={isSelected ? 6 : 4}
                        strokeOpacity="0.2"
                      />
                    )}

                    {/* Animated Packet Pulse Line */}
                    <line
                      x1={srcNode.x}
                      y1={srcNode.y}
                      x2={tgtNode.x}
                      y2={tgtNode.y}
                      stroke={strokeColor}
                      strokeWidth={isSelected ? 2.5 : 1.5}
                      strokeDasharray={link.isSuspicious ? '6 6' : '3 3'}
                      className={link.isSuspicious ? 'animate-packet-pulse' : ''}
                    />

                    {/* Protocol & Flow Volume Label Pill */}
                    <rect
                      x={midX - 58}
                      y={midY - 10}
                      width={116}
                      height={20}
                      rx={4}
                      fill="#080c14"
                      stroke={strokeColor}
                      strokeWidth={1}
                      strokeOpacity={0.6}
                    />
                    <text
                      x={midX}
                      y={midY + 4}
                      fill="#cbd5e1"
                      fontSize="9"
                      fontFamily="monospace"
                      textAnchor="middle"
                      fontWeight="bold"
                    >
                      {link.protocol} ({link.category})
                    </text>
                  </g>
                );
              })}

              {/* Topology Nodes */}
              {nodes.map((node) => {
                const isSelected = node.id === selectedNodeId;

                const nodeColors = {
                  attacker: {
                    border: '#ef4444',
                    fill: '#1f1315',
                    badge: '#ef4444',
                    icon: 'ALERT',
                  },
                  target: {
                    border: '#f59e0b',
                    fill: '#1a1711',
                    badge: '#f59e0b',
                    icon: 'GATEWAY',
                  },
                  auth_server: {
                    border: '#3b82f6',
                    fill: '#0f172a',
                    badge: '#3b82f6',
                    icon: 'AUTH',
                  },
                  external_c2: {
                    border: '#dc2626',
                    fill: '#200d0e',
                    badge: '#dc2626',
                    icon: 'C2',
                  },
                  benign: {
                    border: '#10b981',
                    fill: '#0d1f18',
                    badge: '#10b981',
                    icon: 'CLEAN',
                  },
                };

                const style = nodeColors[node.role];

                return (
                  <g
                    key={node.id}
                    transform={`translate(${node.x}, ${node.y})`}
                    onClick={() => setSelectedNodeId(node.id)}
                    className="cursor-pointer transition-all duration-200"
                  >
                    {/* Pulsing Aura if critical */}
                    {(node.status === 'critical' || isSelected) && (
                      <circle
                        r={isSelected ? 32 : 28}
                        fill="none"
                        stroke={style.border}
                        strokeWidth="2"
                        strokeOpacity="0.4"
                        className="animate-ping"
                        style={{ animationDuration: '3s' }}
                      />
                    )}

                    {/* Outer Hex / Circle Ring */}
                    <circle
                      r={24}
                      fill={style.fill}
                      stroke={style.border}
                      strokeWidth={isSelected ? 3 : 1.5}
                      className="filter drop-shadow-md"
                    />

                    {/* Inner Role Tag */}
                    <text
                      y={4}
                      fill={style.border}
                      fontSize="9"
                      fontFamily="monospace"
                      fontWeight="bold"
                      textAnchor="middle"
                    >
                      {style.icon}
                    </text>

                    {/* Node IP Text */}
                    <text
                      y={38}
                      fill={isSelected ? '#22d3ee' : '#f8fafc'}
                      fontSize="11"
                      fontFamily="monospace"
                      fontWeight="bold"
                      textAnchor="middle"
                    >
                      {node.ip}
                    </text>

                    {/* Node Role Sub-label */}
                    <text
                      y={50}
                      fill="#94a3b8"
                      fontSize="9"
                      fontFamily="sans-serif"
                      textAnchor="middle"
                    >
                      {node.label.length > 24 ? node.label.slice(0, 24) + '...' : node.label}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>

        {/* Node Inspector Drawer (4 of 12 cols) */}
        <div className="lg:col-span-4 bg-graphite-900 p-5 flex flex-col justify-between space-y-4">
          <div>
            <div className="flex items-center justify-between border-b border-graphite-750 pb-3">
              <div>
                <span className="text-[10px] font-mono uppercase text-graphite-400 font-bold block">
                  ENTITY INSPECTOR
                </span>
                <h3 className="text-sm font-mono font-bold text-cyan-300">
                  {selectedNode.ip}
                </h3>
              </div>
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${
                  selectedNode.status === 'critical'
                    ? 'bg-vermilion-500/20 text-vermilion-300 border border-vermilion-500/40'
                    : selectedNode.status === 'high'
                    ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                    : selectedNode.status === 'medium'
                    ? 'bg-blue-500/20 text-blue-300 border border-blue-500/40'
                    : 'bg-olive-500/20 text-olive-300 border border-olive-500/40'
                }`}
              >
                {selectedNode.status}
              </span>
            </div>

            {/* Node Metadata Grid */}
            <div className="mt-3 space-y-2.5 text-xs font-mono">
              <div className="p-2.5 bg-graphite-850 rounded border border-graphite-750 space-y-1">
                <div className="flex justify-between text-graphite-400 text-[11px]">
                  <span>Host Designation:</span>
                  <span className="text-white font-medium">{selectedNode.label}</span>
                </div>
                <div className="flex justify-between text-graphite-400 text-[11px]">
                  <span>Calculated Risk Score:</span>
                  <span
                    className={`font-bold ${
                      selectedNode.riskScore > 80
                        ? 'text-vermilion-400'
                        : selectedNode.riskScore > 50
                        ? 'text-amber-400'
                        : 'text-olive-400'
                    }`}
                  >
                    {selectedNode.riskScore} / 100
                  </span>
                </div>
                <div className="flex justify-between text-graphite-400 text-[11px]">
                  <span>Monitored Flow Volume:</span>
                  <span className="text-slate-200">{selectedNode.flows} flows recorded</span>
                </div>
                <div className="flex justify-between text-graphite-400 text-[11px]">
                  <span>Associated Alerts:</span>
                  <span className="text-vermilion-400 font-bold">{selectedNode.alertCount} critical detections</span>
                </div>
              </div>

              {/* Observed Services & OS Telemetry */}
              <div>
                <span className="text-[10px] font-mono uppercase text-graphite-400 font-bold block mb-1.5">
                  Observed Fingerprints & Active Ports
                </span>
                <div className="space-y-1">
                  {selectedNode.services.map((svc, i) => (
                    <div
                      key={i}
                      className="px-2.5 py-1 bg-graphite-950 rounded border border-graphite-800 text-[11px] text-slate-300 flex items-center justify-between"
                    >
                      <span>{svc}</span>
                      <span className="text-[9px] text-graphite-500">PROBED</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Flow Evidence Anchor */}
              <div className="p-2.5 bg-cyan-950/20 border border-cyan-500/30 rounded text-[11px] text-cyan-200 space-y-1">
                <div className="flex items-center space-x-1.5 font-bold text-cyan-300">
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>Ground-Truth Investigation Anchor</span>
                </div>
                <p className="text-[10px] text-cyan-400/80 leading-relaxed font-sans">
                  Entity is cross-referenced in active investigation CASE-2026-0842 with 4 verified flow evidence records.
                </p>
              </div>
            </div>
          </div>

          <div className="pt-2 border-t border-graphite-750 flex items-center space-x-2">
            <button
              onClick={() => onNavigate('investigation')}
              className="flex-1 py-1.5 bg-cyan-500 hover:bg-cyan-400 text-graphite-950 rounded text-xs font-sans font-bold flex items-center justify-center space-x-1 transition cursor-pointer"
            >
              <span>Investigate Entity</span>
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
            <button
              onClick={() => onNavigate('alerts')}
              className="p-1.5 bg-graphite-800 hover:bg-graphite-750 border border-graphite-700 text-slate-200 rounded text-xs transition cursor-pointer"
              title="View Filtered Alerts"
            >
              <ExternalLink className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
