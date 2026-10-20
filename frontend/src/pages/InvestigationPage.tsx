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
} from 'lucide-react';

export const InvestigationPage: React.FC = () => {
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
      dst_ip: '10.0.0.1',
      protocol: 'SSH',
      content_hash: 'sha256-9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e',
      raw_payload: {
        'Log Facility': 'authpriv',
        'Host': 'gateway-internal-01',
        'Service': 'sshd',
        'Event': 'Failed password',
        'User': 'admin',
        'Remote IP': '192.168.1.105',
        'Remote Port': 48212,
        'Failure Count': 4,
      },
    },
    {
      id: 'evd-4',
      evidence_uid: 'EVD-004',
      source_dataset_id: 'ds-cicids-2017',
      source_row_id: '8',
      timestamp: '2026-10-20T08:15:02.190Z',
      type: 'network_flow',
      title: 'Command & Control Beaconing Flow Signature',
      summary: '192.168.1.105 -> 198.51.100.44:8080 [Periodic Beacon]',
      src_ip: '192.168.1.105',
      dst_ip: '198.51.100.44',
      protocol: 'TCP',
      content_hash: 'sha256-1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809',
      raw_payload: {
        'Source IP': '192.168.1.105',
        'Destination IP': '198.51.100.44',
        'Destination Port': 8080,
        'Flow Duration': 1800000,
        'Flow IAT Mean': 85714.2,
        'Bwd Packet Length Mean': 240.0,
        'Ground Truth Label': 'Botnet',
      },
    },
  ];

  // Timeline Event Sequence
  const initialTimelineEvents: TimelineEventItem[] = [
    {
      id: 'tl-1',
      evidence_uid: 'EVD-001',
      timestamp: '2026-10-20T08:14:22.105Z',
      eventType: 'flow',
      title: 'DDoS Volume Surge (25 Pkts / 58 KB/s)',
      src_ip: '192.168.1.105',
      dst_ip: '10.0.0.1',
      protocol: 'TCP',
      prediction: {
        label: 'DDoS',
        confidence: 0.96,
        isModelPrediction: true,
      },
      details: 'Forward unidirectional burst directed at port 80 with zero response packets and elevated flow byte density.',
      evidenceRef: initialEvidenceList[0],
    },
    {
      id: 'tl-2',
      evidence_uid: 'EVD-002',
      timestamp: '2026-10-20T08:14:25.412Z',
      eventType: 'flow',
      title: 'Reconnaissance Probe / TCP SYN Flagged',
      src_ip: '192.168.1.105',
      dst_ip: '10.0.0.1',
      protocol: 'TCP',
      prediction: {
        label: 'PortScan',
        confidence: 0.91,
        isModelPrediction: true,
      },
      details: 'Sparse probe packets sent with SYN flag active and long flow duration, matching port sweep behavior.',
      evidenceRef: initialEvidenceList[1],
    },
    {
      id: 'tl-3',
      evidence_uid: 'EVD-003',
      timestamp: '2026-10-20T08:14:29.800Z',
      eventType: 'auth',
      title: 'Authentication Failures on Internal Bastion',
      src_ip: '192.168.1.105',
      dst_ip: '10.0.0.1',
      protocol: 'SSH',
      details: 'Four consecutive authentication failures for non-existent root/admin accounts from matching source IP.',
      evidenceRef: initialEvidenceList[2],
    },
    {
      id: 'tl-4',
      evidence_uid: 'EVD-004',
      timestamp: '2026-10-20T08:15:02.190Z',
      eventType: 'alert',
      title: 'Periodic Outbound Beaconing to External IP',
      src_ip: '192.168.1.105',
      dst_ip: '198.51.100.44',
      protocol: 'TCP',
      prediction: {
        label: 'Botnet',
        confidence: 0.88,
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

  return (
    <div className="flex flex-col min-h-screen bg-[#fcfbf9]">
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
      <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 gap-0 border-b border-stone-200">
        {/* COLUMN 1: EVIDENCE REGISTER (4 of 12 cols on desktop) */}
        <div className="lg:col-span-4 border-r border-stone-200 flex flex-col bg-white">
          {/* Header & Filter Controls */}
          <div className="p-3.5 border-b border-stone-200 bg-stone-50 space-y-2.5">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-serif font-bold text-stone-900 uppercase tracking-wider">
                Evidence Register ({filteredEvidence.length})
              </h3>
              <span className="text-[10px] font-mono text-stone-500 font-bold bg-stone-200/60 px-1.5 py-0.5 rounded">
                IMMUTABLE STORE
              </span>
            </div>

            {/* Search */}
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-stone-400 absolute left-2.5 top-2" />
              <input
                type="text"
                placeholder="Search evidence UIDs, IPs, titles..."
                value={evidenceSearch}
                onChange={(e) => setEvidenceSearch(e.target.value)}
                className="w-full pl-8 pr-3 py-1 bg-white border border-stone-300 rounded text-xs font-mono text-stone-800 placeholder-stone-400 focus:outline-none focus:border-stone-800"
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
                      ? 'bg-stone-900 text-white font-medium'
                      : 'text-stone-600 hover:bg-stone-200/70'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>
          </div>

          {/* Evidence List */}
          <div className="divide-y divide-stone-200 max-h-80 overflow-y-auto">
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
          <div className="p-3 border-t-2 border-stone-300 bg-stone-50 flex-1 min-h-[320px]">
            <EvidenceDetailPanel evidence={selectedEvidence} />
          </div>
        </div>

        {/* COLUMN 2: EVENT CORRELATION TIMELINE (4 of 12 cols) */}
        <div className="lg:col-span-4 border-r border-stone-200 flex flex-col bg-white">
          <EventTimeline
            events={initialTimelineEvents}
            selectedEvidenceUid={selectedEvidence?.evidence_uid || null}
            onSelectEvent={(ev) => setSelectedEvidence(ev.evidenceRef)}
          />

          {/* Bottom Center: Incident Narrative & Evidence Gaps Panel */}
          <div className="p-4 border-t border-stone-200 bg-stone-50 space-y-3">
            <h4 className="text-xs font-serif font-bold text-stone-900 uppercase tracking-wider flex items-center space-x-1.5">
              <FileCheck className="w-4 h-4 text-olive-800" />
              <span>Correlated Incident Narrative</span>
            </h4>
            <p className="text-xs text-stone-700 font-serif leading-relaxed">
              Between 08:14:22 and 08:14:29 UTC, internal host <span className="font-mono font-bold text-stone-900">192.168.1.105</span> generated high-density TCP SYN flood traffic targeting internal gateway port 80 (<span className="font-mono text-blue-700">EVD-001</span>), immediately succeeded by sequential port probing (<span className="font-mono text-blue-700">EVD-002</span>) and repeated authentication failures (<span className="font-mono text-blue-700">EVD-003</span>).
            </p>

            {/* Verification Gaps Banner */}
            <div className="p-3 rounded bg-amber-50 border border-amber-200 text-xs text-amber-900 space-y-1">
              <div className="flex items-center space-x-1.5 font-bold">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-700" />
                <span>Verification Warning (Agent 6)</span>
              </div>
              <p className="text-[11px] text-amber-800 leading-normal font-sans">
                External Botnet attribution for record <strong className="font-mono">EVD-004</strong> is classified as an unverified hypothesis. Ground truth data lacks external reputation proof. Human review required.
              </p>
            </div>
          </div>
        </div>

        {/* COLUMN 3: MULTI-AGENT FINDINGS & VERIFICATION (4 of 12 cols) */}
        <div className="lg:col-span-4 flex flex-col bg-stone-50/50 p-4 space-y-3 overflow-y-auto max-h-[calc(100vh-140px)]">
          <div className="flex items-center justify-between pb-2 border-b border-stone-200">
            <div>
              <h3 className="text-xs font-serif font-bold text-stone-900 uppercase tracking-wider flex items-center space-x-1.5">
                <Bot className="w-4 h-4 text-stone-800" />
                <span>Agent Findings & Verification</span>
              </h3>
              <p className="text-[11px] text-stone-500 font-sans mt-0.5">
                7 Specialized AI Agents with evidence grounding checks.
              </p>
            </div>

            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-stone-200 text-stone-700 font-bold">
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
          <div className="p-4 bg-white border border-stone-200 rounded-lg space-y-2 shadow-xs">
            <div className="flex items-center space-x-2 text-xs font-bold text-stone-900">
              <UserCheck className="w-4 h-4 text-stone-700" />
              <span>Human Analyst Final Adjudication</span>
            </div>
            <p className="text-[11px] text-stone-600 font-sans leading-relaxed">
              Before consequential firewall or IP isolation response, the human analyst must review all flagged contradictions and confirm evidence provenance.
            </p>
            <div className="flex items-center space-x-2 pt-1">
              <button
                onClick={() => alert('Investigation confirmed and closed with verified evidence log.')}
                className="w-full py-2 bg-stone-900 hover:bg-stone-800 text-white rounded text-xs font-sans font-medium transition cursor-pointer"
              >
                Sign Off & Close Investigation
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
