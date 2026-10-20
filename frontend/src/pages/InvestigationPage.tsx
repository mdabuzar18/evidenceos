import React, { useState } from 'react';
import {
  CaseSummaryStrip,
} from '../components/evidence/CaseSummaryStrip';
import {
  EvidenceRow,
  EvidenceRecordItem,
} from '../components/evidence/EvidenceRow';
import {
  EvidenceDetailPanel,
} from '../components/evidence/EvidenceDetailPanel';
import {
  EventTimeline,
  TimelineEventItem,
} from '../components/evidence/EventTimeline';
import {
  AgentFindingCard,
  FindingItem,
} from '../components/evidence/AgentFindingCard';
import {
  Search,
  Filter,
  CheckCircle2,
  AlertTriangle,
  FileCheck,
  ShieldAlert,
  Bot,
  UserCheck,
  ArrowRight,
  Sparkles,
  GitGraph,
  GitCommit,
  Table as TableIcon,
  Cpu,
  Layers,
  FileDown,
  Clock,
  Eye,
  Check,
} from 'lucide-react';

export const InvestigationPage: React.FC = () => {
  // Center View Mode: 'graph' | 'timeline' | 'table'
  const [centerViewMode, setCenterViewMode] = useState<'graph' | 'timeline' | 'table'>('graph');

  // Sample forensic case dataset records
  const initialEvidenceList: EvidenceRecordItem[] = [
    {
      id: 'evd-1',
      evidence_uid: 'EVD-001',
      source_dataset_id: 'ds-cicids-2017',
      source_row_id: '5',
      timestamp: '2026-10-20T08:14:22.105Z',
      type: 'network_flow',
      title: 'High-Volume TCP SYN Inbound Flow Burst',
      summary: '192.168.1.105 -> 10.0.0.1:80 [TCP SYN Flood Signature]',
      src_ip: '192.168.1.105',
      dst_ip: '10.0.0.1',
      protocol: 'TCP',
      content_hash: 'sha256-4a5c89f1d2e3b7c8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abc',
      raw_payload: {
        'Source IP': '192.168.1.105',
        'Destination IP': '10.0.0.1',
        'Destination Port': 80,
        'Flow Duration': 250000,
        'Total Fwd Packets': 25,
        'Total Backward Packets': 0,
        'Total Length of Fwd Packets': 14500,
        'Fwd Packet Length Mean': 580.0,
        'Flow Bytes/s': 58000.0,
        'Flow Packets/s': 100.0,
        'SYN Flag Count': 1,
        'ACK Flag Count': 0,
        'Ground Truth Label': 'DDoS',
      },
    },
    {
      id: 'evd-2',
      evidence_uid: 'EVD-002',
      source_dataset_id: 'ds-cicids-2017',
      source_row_id: '2',
      timestamp: '2026-10-20T08:14:25.412Z',
      type: 'network_flow',
      title: 'Sequential Port Probing Across Well-Known Ports',
      summary: '192.168.1.105 -> 10.0.0.1:80 [TCP PortScan Probe]',
      src_ip: '192.168.1.105',
      dst_ip: '10.0.0.1',
      protocol: 'TCP',
      content_hash: 'sha256-7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4',
      raw_payload: {
        'Source IP': '192.168.1.105',
        'Destination IP': '10.0.0.1',
        'Destination Port': 80,
        'Flow Duration': 1200000,
        'Total Fwd Packets': 2,
        'Total Backward Packets': 0,
        'Flow Packets/s': 1.6,
        'SYN Flag Count': 1,
        'ACK Flag Count': 0,
        'Ground Truth Label': 'PortScan',
      },
    },
    {
      id: 'evd-3',
      evidence_uid: 'EVD-003',
      source_dataset_id: 'ds-syslog-auth',
      source_row_id: '88',
      timestamp: '2026-10-20T08:14:29.800Z',
      type: 'auth_log',
      title: 'Repeated SSH Authentication Failure Burst',
      summary: 'Failed password for invalid user admin from 192.168.1.105 port 48212',
      src_ip: '192.168.1.105',
      dst_ip: '10.0.0.2',
      protocol: 'SSH',
      content_hash: 'sha256-11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff',
      raw_payload: {
        'Log Facility': 'authpriv',
        'Syslog Tag': 'sshd[48212]',
        'Source IP': '192.168.1.105',
        'Destination Host': '10.0.0.2',
        'Attempted Username': 'admin',
        'Failure Reason': 'Invalid user / authentication failed',
        'Burst Count': 4,
      },
    },
    {
      id: 'evd-4',
      evidence_uid: 'EVD-004',
      source_dataset_id: 'ds-cicids-2017',
      source_row_id: '9',
      timestamp: '2026-10-20T08:15:02.044Z',
      type: 'network_flow',
      title: 'Periodic Outbound Beaconing to External IP',
      summary: '10.0.0.1 -> 198.51.100.44:8080 [Potential C2 Beacon]',
      src_ip: '10.0.0.1',
      dst_ip: '198.51.100.44',
      protocol: 'TCP',
      content_hash: 'sha256-99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa',
      raw_payload: {
        'Source IP': '10.0.0.1',
        'Destination IP': '198.51.100.44',
        'Destination Port': 8080,
        'Flow Duration': 600000,
        'Total Fwd Packets': 7,
        'Total Backward Packets': 5,
        'Flow Bytes/s': 85.7,
        'Ground Truth Label': 'Bot',
        'Hypothesis Status': 'Unverified external threat intelligence',
      },
    },
  ];

  // Correlation Timeline Events
  const initialTimelineEvents: TimelineEventItem[] = [
    {
      id: 'evt-1',
      evidence_uid: 'EVD-001',
      timestamp: '2026-10-20T08:14:22.105Z',
      eventType: 'flow',
      title: 'Inbound Flow Burst Detected (DDoS Signature)',
      src_ip: '192.168.1.105',
      dst_ip: '10.0.0.1',
      protocol: 'TCP',
      prediction: {
        label: 'DDoS',
        confidence: 0.96,
        isModelPrediction: true,
      },
      details: 'Flow byte rate exceeded 58 KB/s with unacknowledged SYN flags. Triggered IDS rule 104.',
      evidenceRef: initialEvidenceList[0],
    },
    {
      id: 'evt-2',
      evidence_uid: 'EVD-002',
      timestamp: '2026-10-20T08:14:25.412Z',
      eventType: 'flow',
      title: 'PortScan Activity Across Common Web Ports',
      src_ip: '192.168.1.105',
      dst_ip: '10.0.0.1',
      protocol: 'TCP',
      prediction: {
        label: 'PortScan',
        confidence: 0.91,
        isModelPrediction: true,
      },
      details: 'Low packet count (2 fwd) with long duration. Correlates with pre-attack reconnaissance.',
      evidenceRef: initialEvidenceList[1],
    },
    {
      id: 'evt-3',
      evidence_uid: 'EVD-003',
      timestamp: '2026-10-20T08:14:29.800Z',
      eventType: 'auth',
      title: 'SSH Authentication Failures Burst on Internal Gateway',
      src_ip: '192.168.1.105',
      dst_ip: '10.0.0.2',
      protocol: 'SSH',
      details: 'Four repeated invalid user login attempts logged within 7 seconds.',
      evidenceRef: initialEvidenceList[2],
    },
    {
      id: 'evt-4',
      evidence_uid: 'EVD-004',
      timestamp: '2026-10-20T08:15:02.044Z',
      eventType: 'alert',
      title: 'Periodic Outbound Beaconing to External IP',
      src_ip: '10.0.0.1',
      dst_ip: '198.51.100.44',
      protocol: 'TCP',
      prediction: {
        label: 'Botnet (Hypothesis)',
        confidence: 0.89,
        isModelPrediction: true,
      },
      details: 'Regular inter-arrival times (85.7ms) indicating programmatic keepalive communication.',
      evidenceRef: initialEvidenceList[3],
    },
  ];

  // Agent Findings
  const initialFindings: FindingItem[] = [
    {
      id: 'fnd-1',
      finding_uid: 'FND-001',
      agent_name: 'Agent 1: Data Collection Agent',
      title: 'Four Telemetry Records Ingested & Verified with SHA-256 Digest',
      description: 'Extracted flow records from CICIDS2017 partition and correlating authentication syslog records. Original timestamps preserved without interpolation.',
      finding_type: 'observed_fact',
      supporting_evidence_uids: ['EVD-001', 'EVD-002', 'EVD-003', 'EVD-004'],
      verification_status: 'observed',
      confidence: 1.0,
      reasoning: 'Data records verified against on-disk CSV row offsets and cryptographic content hashes.',
    },
    {
      id: 'fnd-2',
      finding_uid: 'FND-002',
      agent_name: 'Agent 2: Intrusion Detection Agent',
      title: 'Random Forest Model Classifies Inbound Flows as DDoS & PortScan',
      description: 'Random Forest model version v1.0.0 scored flow EVD-001 with 96% confidence for DDoS and EVD-002 with 91% confidence for PortScan.',
      finding_type: 'model_prediction',
      supporting_evidence_uids: ['EVD-001', 'EVD-002'],
      verification_status: 'model_predicted',
      confidence: 0.96,
      reasoning: 'Inference produced on standardized numerical flow features (Flow Duration, Fwd Packets, Flow Bytes/s).',
      limitations: 'Model predictions indicate statistical anomaly similarity; they do not establish attacker intent independently.',
    },
    {
      id: 'fnd-3',
      finding_uid: 'FND-003',
      agent_name: 'Agent 3: Network Analysis Agent',
      title: 'Single Source IP 192.168.1.105 Associated with Unidirectional Traffic',
      description: 'Zero backward packets observed on EVD-001 and EVD-002. Total forward data volume 14.5 KB transmitted in 250 milliseconds.',
      finding_type: 'observed_fact',
      supporting_evidence_uids: ['EVD-001', 'EVD-002'],
      verification_status: 'verified',
      confidence: 1.0,
      reasoning: 'Analyzed packet counts and TCP flag metrics directly available in the flow record headers.',
    },
    {
      id: 'fnd-4',
      finding_uid: 'FND-004',
      agent_name: 'Agent 4: Log Investigation Agent',
      title: 'Authentication Failures Occurred 7.7 Seconds Post-Traffic Burst',
      description: 'Four invalid SSH authentication attempts logged from 192.168.1.105 at 08:14:29. Temporal association confirmed; causation remains unverified.',
      finding_type: 'observed_fact',
      supporting_evidence_uids: ['EVD-003'],
      verification_status: 'verified',
      confidence: 0.95,
      reasoning: 'Timestamp alignment confirmed against authpriv log facility.',
      limitations: 'Temporal coincidence cannot definitively prove whether authentication attempts were automated by the same actor.',
    },
    {
      id: 'fnd-5',
      finding_uid: 'FND-005',
      agent_name: 'Agent 5: Explanation Agent',
      title: 'Feature Attributions Dominated by High Flow Bytes/s & SYN Ratios',
      description: 'SHAP tree attribution indicates Flow Bytes/s (+0.38) and SYN Flag (+0.24) pushed model prediction toward DDoS classification.',
      finding_type: 'ai_interpretation',
      supporting_evidence_uids: ['EVD-001'],
      verification_status: 'ai_interpreted',
      confidence: 0.89,
      reasoning: 'Computed using TreeExplainer on trained Random Forest baseline model.',
      limitations: 'High feature contribution does not prove malicious intent or compromise.',
    },
    {
      id: 'fnd-6',
      finding_uid: 'FND-006',
      agent_name: 'Agent 6: Verification Agent',
      title: 'Gaps Flagged: C2 Attribution to External IP Requires External WHOIS',
      description: 'External outbound connection (EVD-004) to 198.51.100.44 is suspicious but lacks external threat intelligence verification in local dataset.',
      finding_type: 'verified_conclusion',
      supporting_evidence_uids: ['EVD-004'],
      verification_status: 'contradicted',
      contradiction_notes: 'Botnet claim on EVD-004 relies strictly on flow inter-arrival times; external threat intelligence is unverified in offline dataset.',
      confidence: 0.72,
      reasoning: 'Verification rule enforced: Claims of external compromise must cite verified external lookups, not fabricated reputations.',
      limitations: 'Human analyst review recommended before executing host isolation.',
    },
    {
      id: 'fnd-7',
      finding_uid: 'FND-007',
      agent_name: 'Agent 7: Incident Reporting Agent',
      title: 'Incident Dossier Synthesized with Verifiable Evidence Chain',
      description: 'Compiled structured incident timeline linking 4 evidence items to 6 distinct agent findings. Ready for formal audit review.',
      finding_type: 'verified_conclusion',
      supporting_evidence_uids: ['EVD-001', 'EVD-002', 'EVD-003', 'EVD-004'],
      verification_status: 'verified',
      confidence: 0.94,
      reasoning: 'All claims cross-referenced to immutable evidence hashes.',
    },
  ];

  const [evidenceList] = useState<EvidenceRecordItem[]>(initialEvidenceList);
  const [selectedEvidence, setSelectedEvidence] = useState<EvidenceRecordItem | null>(
    initialEvidenceList[0]
  );
  const [evidenceFilter, setEvidenceFilter] = useState<string>('all');
  const [evidenceSearch, setEvidenceSearch] = useState<string>('');

  const filteredEvidence = evidenceList.filter((ev) => {
    const matchesFilter = evidenceFilter === 'all' || ev.type === evidenceFilter;
    const matchesSearch =
      !evidenceSearch.trim() ||
      ev.evidence_uid.toLowerCase().includes(evidenceSearch.toLowerCase()) ||
      ev.title.toLowerCase().includes(evidenceSearch.toLowerCase()) ||
      (ev.src_ip && ev.src_ip.includes(evidenceSearch));
    return matchesFilter && matchesSearch;
  });

  const handleSelectEvidenceByUid = (uid: string) => {
    const item = evidenceList.find((e) => e.evidence_uid === uid);
    if (item) {
      setSelectedEvidence(item);
    }
  };

  // Agent State Machine Pipeline Definition
  const agentPipeline = [
    { name: 'Agent 1', role: 'Data Collector', status: 'verified', latency: '24ms', desc: 'SHA-256 Verified' },
    { name: 'Agent 2', role: 'Detection (RF)', status: 'model_predicted', latency: '82ms', desc: 'DDoS (96%)' },
    { name: 'Agent 3', role: 'Net Analysis', status: 'verified', latency: '45ms', desc: 'Zero ACK / SYN ratio' },
    { name: 'Agent 4', role: 'Log Ingest', status: 'verified', latency: '38ms', desc: 'SSH Auth Failures' },
    { name: 'Agent 5', role: 'XAI (SHAP)', status: 'ai_interpreted', latency: '140ms', desc: 'Bytes/s +0.38' },
    { name: 'Agent 6', role: 'Verification', status: 'contradicted', latency: '65ms', desc: 'Gap: External C2' },
    { name: 'Agent 7', role: 'Report Synth', status: 'verified', latency: '54ms', desc: 'Evidence Linked' },
  ];

  return (
    <div className="flex flex-col flex-1 bg-graphite-950 font-sans">
      {/* 1. Case Summary Strip */}
      <CaseSummaryStrip
        caseId="CASE-2026-0842"
        category="Distributed Denial of Service & Port Reconnaissance"
        severity="high"
        status="verified"
        datasetName="CICIDS2017 Sample Flow Capture"
        analyst="Analyst Marcus Vance (SOC L2)"
        timestamp="2026-10-20T08:14:22.000Z"
        onExportReport={() => alert('Generating formal forensic case report...')}
      />

      {/* 2. Main Three-Column Forensic Workbench */}
      <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 gap-0 border-b border-graphite-750">
        {/* COLUMN 1: EVIDENCE REGISTER (4 of 12 cols) */}
        <div className="lg:col-span-4 border-r border-graphite-750 flex flex-col bg-graphite-900">
          {/* Header & Filter Controls */}
          <div className="p-3.5 border-b border-graphite-750 bg-graphite-850 space-y-2.5">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-serif font-bold text-white uppercase tracking-wider">
                Evidence Register ({filteredEvidence.length})
              </h3>
              <span className="text-[10px] font-mono text-cyan-400 font-bold bg-cyan-950/60 px-2 py-0.5 rounded border border-cyan-500/30">
                IMMUTABLE STORE
              </span>
            </div>

            {/* Search */}
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-graphite-400 absolute left-2.5 top-2" />
              <input
                type="text"
                placeholder="Search evidence UIDs, IPs, titles..."
                value={evidenceSearch}
                onChange={(e) => setEvidenceSearch(e.target.value)}
                className="w-full pl-8 pr-3 py-1 bg-graphite-950 border border-graphite-700 rounded text-xs font-mono text-slate-100 placeholder-graphite-500 focus:outline-none focus:border-cyan-500"
              />
            </div>

            {/* Type Filters */}
            <div className="flex items-center space-x-1 text-[11px] font-sans">
              {[
                { id: 'all', label: 'All Records' },
                { id: 'network_flow', label: 'Flows' },
                { id: 'auth_log', label: 'Auth' },
                { id: 'system_event', label: 'System' },
              ].map((f) => (
                <button
                  key={f.id}
                  onClick={() => setEvidenceFilter(f.id)}
                  className={`px-2 py-0.5 rounded cursor-pointer transition ${
                    evidenceFilter === f.id
                      ? 'bg-cyan-500/20 text-cyan-300 font-bold border border-cyan-500/40'
                      : 'text-graphite-400 hover:bg-graphite-800'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>
          </div>

          {/* Evidence List */}
          <div className="divide-y divide-graphite-800/80 max-h-72 overflow-y-auto">
            {filteredEvidence.map((ev) => (
              <EvidenceRow
                key={ev.id}
                evidence={ev}
                isSelected={selectedEvidence?.evidence_uid === ev.evidence_uid}
                onSelect={setSelectedEvidence}
              />
            ))}
          </div>

          {/* Selected Evidence Detail Inspector */}
          <div className="p-3 border-t-2 border-graphite-750 bg-graphite-950 flex-1 min-h-[300px]">
            <EvidenceDetailPanel evidence={selectedEvidence} />
          </div>
        </div>

        {/* COLUMN 2: CENTER VIEW CANVAS (4 of 12 cols) */}
        <div className="lg:col-span-4 border-r border-graphite-750 flex flex-col bg-graphite-900">
          {/* View Mode Switcher Header */}
          <div className="p-3 border-b border-graphite-750 bg-graphite-850 flex items-center justify-between">
            <div>
              <span className="text-[10px] font-mono uppercase text-graphite-400 font-bold block">
                CORRELATION CANVAS
              </span>
              <h3 className="text-xs font-serif font-bold text-white">
                {centerViewMode === 'graph' ? 'Evidence Relationship Graph' : centerViewMode === 'timeline' ? 'Event Correlation Timeline' : 'Raw Telemetry Table'}
              </h3>
            </div>

            <div className="flex bg-graphite-800 p-0.5 rounded text-xs font-sans font-medium border border-graphite-700">
              <button
                onClick={() => setCenterViewMode('graph')}
                className={`flex items-center space-x-1 px-2 py-1 rounded cursor-pointer transition ${
                  centerViewMode === 'graph' ? 'bg-cyan-500/20 text-cyan-300 font-bold' : 'text-graphite-400 hover:text-white'
                }`}
                title="Evidence Relationship Graph"
              >
                <GitGraph className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Graph</span>
              </button>
              <button
                onClick={() => setCenterViewMode('timeline')}
                className={`flex items-center space-x-1 px-2 py-1 rounded cursor-pointer transition ${
                  centerViewMode === 'timeline' ? 'bg-cyan-500/20 text-cyan-300 font-bold' : 'text-graphite-400 hover:text-white'
                }`}
                title="Correlation Timeline"
              >
                <GitCommit className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Timeline</span>
              </button>
              <button
                onClick={() => setCenterViewMode('table')}
                className={`flex items-center space-x-1 px-2 py-1 rounded cursor-pointer transition ${
                  centerViewMode === 'table' ? 'bg-cyan-500/20 text-cyan-300 font-bold' : 'text-graphite-400 hover:text-white'
                }`}
                title="Forensic Table"
              >
                <TableIcon className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Table</span>
              </button>
            </div>
          </div>

          {/* Canvas Content Area */}
          <div className="flex-1 overflow-y-auto">
            {centerViewMode === 'graph' ? (
              /* Interactive Evidence Relationship Graph (SVG) */
              <div className="p-4 flex flex-col h-full bg-graphite-950 relative">
                <div className="absolute inset-0 tactical-grid opacity-25 pointer-events-none" />

                <div className="mb-2 flex items-center justify-between text-[11px] font-mono text-graphite-400">
                  <span>Ground-Truth Nodes: 4 Evidence · 7 Findings</span>
                  <span className="text-cyan-400">Click node to inspect</span>
                </div>

                <svg viewBox="0 0 420 380" className="w-full h-auto select-none my-auto">
                  {/* Edges from Bastion Host to Evidence */}
                  <line x1="60" y1="180" x2="160" y2="80" stroke="#ef4444" strokeWidth="2" strokeDasharray="3 3" />
                  <line x1="60" y1="180" x2="160" y2="150" stroke="#f59e0b" strokeWidth="2" strokeDasharray="3 3" />
                  <line x1="60" y1="180" x2="160" y2="220" stroke="#3b82f6" strokeWidth="2" strokeDasharray="3 3" />
                  <line x1="60" y1="180" x2="160" y2="290" stroke="#ef4444" strokeWidth="2" strokeDasharray="3 3" />

                  {/* Edges from Evidence to Detection Model / Findings */}
                  <line x1="190" y1="80" x2="280" y2="130" stroke="#06b6d4" strokeWidth="1.5" />
                  <line x1="190" y1="150" x2="280" y2="130" stroke="#06b6d4" strokeWidth="1.5" />
                  <line x1="190" y1="220" x2="280" y2="230" stroke="#06b6d4" strokeWidth="1.5" />
                  <line x1="190" y1="290" x2="280" y2="230" stroke="#ef4444" strokeWidth="1.5" />

                  {/* Edges to Outcome */}
                  <line x1="310" y1="130" x2="380" y2="180" stroke="#10b981" strokeWidth="2" />
                  <line x1="310" y1="230" x2="380" y2="180" stroke="#f59e0b" strokeWidth="2" />

                  {/* Node: Bastion IP 192.168.1.105 */}
                  <g
                    transform="translate(60, 180)"
                    className="cursor-pointer"
                    onClick={() => handleSelectEvidenceByUid('EVD-001')}
                  >
                    <circle r="22" fill="#241215" stroke="#ef4444" strokeWidth="2" />
                    <text y="4" fill="#ef4444" fontSize="8" fontFamily="monospace" fontWeight="bold" textAnchor="middle">HOST</text>
                    <text y="32" fill="#f8fafc" fontSize="9" fontFamily="monospace" textAnchor="middle">192.168.1.105</text>
                  </g>

                  {/* Nodes: Evidence EVD-001, EVD-002, EVD-003, EVD-004 */}
                  {[
                    { uid: 'EVD-001', y: 80, label: 'SYN Burst', color: '#ef4444' },
                    { uid: 'EVD-002', y: 150, label: 'PortScan', color: '#f59e0b' },
                    { uid: 'EVD-003', y: 220, label: 'SSH Auth', color: '#3b82f6' },
                    { uid: 'EVD-004', y: 290, label: 'C2 Beacon', color: '#ef4444' },
                  ].map((item) => {
                    const isSelected = selectedEvidence?.evidence_uid === item.uid;
                    return (
                      <g
                        key={item.uid}
                        transform={`translate(175, ${item.y})`}
                        className="cursor-pointer"
                        onClick={() => handleSelectEvidenceByUid(item.uid)}
                      >
                        <circle
                          r={isSelected ? 16 : 14}
                          fill="#0d1422"
                          stroke={isSelected ? '#22d3ee' : item.color}
                          strokeWidth={isSelected ? 3 : 1.5}
                        />
                        <text y="3" fill="#cbd5e1" fontSize="7" fontFamily="monospace" fontWeight="bold" textAnchor="middle">
                          {item.uid.replace('EVD-', '')}
                        </text>
                        <text y="24" fill={isSelected ? '#22d3ee' : '#94a3b8'} fontSize="8" fontFamily="sans-serif" textAnchor="middle">
                          {item.label}
                        </text>
                      </g>
                    );
                  })}

                  {/* Nodes: Multi-Agent Model Inference Clusters */}
                  <g transform="translate(295, 130)" className="cursor-pointer">
                    <rect x="-18" y="-18" width="36" height="36" rx="6" fill="#0b1728" stroke="#06b6d4" strokeWidth="1.5" />
                    <text y="4" fill="#22d3ee" fontSize="7" fontFamily="monospace" fontWeight="bold" textAnchor="middle">ML-RF</text>
                    <text y="28" fill="#94a3b8" fontSize="8" fontFamily="sans-serif" textAnchor="middle">Detection</text>
                  </g>

                  <g transform="translate(295, 230)" className="cursor-pointer">
                    <rect x="-18" y="-18" width="36" height="36" rx="6" fill="#1e180d" stroke="#f59e0b" strokeWidth="1.5" />
                    <text y="4" fill="#fbbf24" fontSize="7" fontFamily="monospace" fontWeight="bold" textAnchor="middle">AGENTS</text>
                    <text y="28" fill="#94a3b8" fontSize="8" fontFamily="sans-serif" textAnchor="middle">Verification</text>
                  </g>

                  {/* Node: Incident Verdict */}
                  <g transform="translate(380, 180)" className="cursor-pointer">
                    <circle r="18" fill="#0d231a" stroke="#10b981" strokeWidth="2" />
                    <text y="3" fill="#34d399" fontSize="7" fontFamily="monospace" fontWeight="bold" textAnchor="middle">CASE</text>
                    <text y="28" fill="#34d399" fontSize="8" fontFamily="sans-serif" fontWeight="bold" textAnchor="middle">Verified</text>
                  </g>
                </svg>

                <div className="p-2.5 rounded bg-graphite-900 border border-graphite-750 text-[11px] font-mono text-graphite-400 mt-2">
                  <span className="text-cyan-300 font-bold">Active Evidence Focus:</span>{' '}
                  <span className="text-white">{selectedEvidence?.evidence_uid}</span> — {selectedEvidence?.title}
                </div>
              </div>
            ) : centerViewMode === 'timeline' ? (
              <EventTimeline
                events={initialTimelineEvents}
                selectedEvidenceUid={selectedEvidence?.evidence_uid || null}
                onSelectEvent={(ev) => setSelectedEvidence(ev.evidenceRef)}
              />
            ) : (
              /* Tabular View */
              <div className="p-4 bg-graphite-950 h-full overflow-y-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-graphite-850 text-graphite-400 text-[10px] uppercase border-b border-graphite-750">
                    <tr>
                      <th className="p-2">UID</th>
                      <th className="p-2">Timestamp</th>
                      <th className="p-2">Type</th>
                      <th className="p-2">5-Tuple</th>
                      <th className="p-2">Payload Summary</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-graphite-800 bg-graphite-900">
                    {evidenceList.map((e) => (
                      <tr
                        key={e.id}
                        onClick={() => setSelectedEvidence(e)}
                        className={`cursor-pointer transition ${
                          selectedEvidence?.evidence_uid === e.evidence_uid ? 'bg-cyan-950/40 text-cyan-200' : 'hover:bg-graphite-850 text-slate-300'
                        }`}
                      >
                        <td className="p-2 font-bold text-cyan-300">{e.evidence_uid}</td>
                        <td className="p-2 text-graphite-400 whitespace-nowrap">{new Date(e.timestamp).toLocaleTimeString()}</td>
                        <td className="p-2 uppercase text-[10px] text-graphite-400">{e.type}</td>
                        <td className="p-2 whitespace-nowrap">{e.src_ip} → {e.dst_ip}</td>
                        <td className="p-2 text-slate-200 font-sans text-xs">{e.title}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Bottom Center: Incident Narrative & Evidence Gaps Panel */}
          <div className="p-4 border-t border-graphite-750 bg-graphite-950 space-y-2.5">
            <h4 className="text-xs font-serif font-bold text-white uppercase tracking-wider flex items-center space-x-1.5">
              <FileCheck className="w-4 h-4 text-olive-400" />
              <span>Correlated Incident Narrative</span>
            </h4>
            <p className="text-xs text-graphite-300 font-serif leading-relaxed">
              Between 08:14:22 and 08:14:29 UTC, internal host <span className="font-mono font-bold text-cyan-300">192.168.1.105</span> generated high-density TCP SYN flood traffic targeting internal gateway port 80 (<span className="font-mono text-cyan-400">EVD-001</span>), immediately succeeded by sequential port probing (<span className="font-mono text-cyan-400">EVD-002</span>) and repeated authentication failures (<span className="font-mono text-cyan-400">EVD-003</span>).
            </p>

            {/* Verification Gaps Banner */}
            <div className="p-2.5 rounded bg-amber-500/15 border border-amber-500/30 text-xs text-amber-200 space-y-1">
              <div className="flex items-center space-x-1.5 font-bold text-amber-400">
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>Verification Warning (Agent 6)</span>
              </div>
              <p className="text-[11px] text-amber-200 leading-normal font-sans">
                External Botnet attribution for record <strong className="font-mono text-amber-300">EVD-004</strong> is classified as an unverified hypothesis. Ground truth data lacks external reputation proof. Human review required.
              </p>
            </div>
          </div>
        </div>

        {/* COLUMN 3: MULTI-AGENT FINDINGS & VERIFICATION (4 of 12 cols) */}
        <div className="lg:col-span-4 flex flex-col bg-graphite-900 p-4 space-y-3 overflow-y-auto max-h-[calc(100vh-140px)]">
          <div className="flex items-center justify-between pb-2 border-b border-graphite-750">
            <div>
              <h3 className="text-xs font-serif font-bold text-white uppercase tracking-wider flex items-center space-x-1.5">
                <Bot className="w-4 h-4 text-cyan-400" />
                <span>Agent Findings & Deductions</span>
              </h3>
              <p className="text-[11px] text-graphite-400 font-sans mt-0.5">
                7 Specialized AI Agents with evidence grounding checks.
              </p>
            </div>

            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-graphite-800 text-cyan-300 font-bold border border-graphite-700">
              {initialFindings.length} Claims
            </span>
          </div>

          {/* Cards List */}
          <div className="space-y-3">
            {initialFindings.map((finding) => (
              <AgentFindingCard
                key={finding.id}
                finding={finding}
                onSelectEvidenceUid={handleSelectEvidenceByUid}
              />
            ))}
          </div>

          {/* Human Review & Sign-Off Action */}
          <div className="p-4 bg-graphite-850 border border-graphite-750 rounded-lg space-y-2 shadow-xs">
            <div className="flex items-center space-x-2 text-xs font-bold text-white">
              <UserCheck className="w-4 h-4 text-cyan-400" />
              <span>Human Analyst Final Adjudication</span>
            </div>
            <p className="text-[11px] text-graphite-300 font-sans leading-relaxed">
              Before consequential firewall or IP isolation response, the human analyst must review all flagged contradictions and confirm evidence provenance.
            </p>
            <div className="flex items-center space-x-2 pt-1">
              <button
                onClick={() => alert('Investigation confirmed and closed with verified evidence log.')}
                className="w-full py-2 bg-cyan-500 hover:bg-cyan-400 text-graphite-950 font-bold rounded text-xs font-sans transition cursor-pointer"
              >
                Sign Off & Close Investigation
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* 3. Bottom Multi-Agent Execution Trace State Machine */}
      <div className="p-5 bg-graphite-950 border-t border-graphite-750">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center space-x-2">
            <Cpu className="w-4 h-4 text-cyan-400" />
            <h3 className="font-serif font-bold text-white text-xs uppercase tracking-wider">
              Multi-Agent Orchestration State Machine Trace
            </h3>
          </div>
          <span className="text-[10px] font-mono text-olive-400 font-bold flex items-center space-x-1">
            <Check className="w-3 h-3 text-olive-400" />
            <span>PIPELINE VERIFIED IN 448ms</span>
          </span>
        </div>

        {/* 7-Step Pipeline Grid */}
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2.5 text-xs font-mono">
          {agentPipeline.map((step, idx) => (
            <div
              key={idx}
              className={`p-2.5 rounded border transition ${
                step.status === 'contradicted'
                  ? 'bg-vermilion-500/10 border-vermilion-500/30'
                  : 'bg-graphite-900 border-graphite-750'
              }`}
            >
              <div className="flex items-center justify-between text-[10px]">
                <span className="text-cyan-400 font-bold">{step.name}</span>
                <span className="text-graphite-400">{step.latency}</span>
              </div>
              <p className="mt-1 font-bold text-slate-200 text-[11px] truncate">{step.role}</p>
              <p className="mt-0.5 text-[10px] text-graphite-400 truncate">{step.desc}</p>
              <div className="mt-2 flex items-center space-x-1">
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    step.status === 'contradicted' ? 'bg-amber-400' : 'bg-olive-400'
                  }`}
                />
                <span
                  className={`text-[9px] font-bold uppercase ${
                    step.status === 'contradicted' ? 'text-amber-400' : 'text-olive-400'
                  }`}
                >
                  {step.status === 'contradicted' ? 'FLAGGED' : 'COMPLETED'}
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
