import React, { useState } from 'react';
import {
  FileText,
  FileDown,
  Printer,
  ShieldCheck,
  Calendar,
  Layers,
} from 'lucide-react';
import {
  IncidentReportViewer,
  IncidentReportData,
} from '../components/evidence/IncidentReportViewer';

export const ReportsPage: React.FC = () => {
  const sampleReport: IncidentReportData = {
    id: 'rep-001',
    report_uid: 'REP-2026-10-20-001',
    case_id: 'CASE-2026-0842',
    title: 'Multi-Stage Inbound DDoS Flood & Lateral Authentication Probing',
    created_at: '2026-10-20T08:30:00Z',
    status: 'verified',
    severity: 'high',
    executive_summary:
      'On 2026-10-20 at 08:14:22 UTC, automated detection agents identified a severe volumetric traffic burst originating from internal endpoint 192.168.1.105 targeting gateway port 80. Subsequent temporal correlation revealed sequential port scanning and four repeated SSH authentication failures within 7.7 seconds. Independent algorithmic verification by Agent 6 confirmed that traffic volume and host probes match empirical DDoS signatures, while outbound keepalive signaling remains unverified pending external threat intelligence lookups.',
    dataset_source: 'CICIDS2017 Sample Flow Partition (data/samples/sample_cicids2017.csv)',
    model_version: 'RandomForest-IDS-v1.0.0 (Trained on 38 flow attributes)',
    timeline: [
      {
        timestamp: '2026-10-20T08:14:22.105Z',
        evidence_uid: 'EVD-001',
        event: 'High-density unidirectional TCP SYN burst (25 packets, 58 KB/s) targeting port 80 with 0 return packets.',
      },
      {
        timestamp: '2026-10-20T08:14:25.412Z',
        evidence_uid: 'EVD-002',
        event: 'Sequential port probing across gateway ports with extended duration (1,200ms) and SYN flags active.',
      },
      {
        timestamp: '2026-10-20T08:14:29.800Z',
        evidence_uid: 'EVD-003',
        event: 'Four consecutive failed SSH authentication attempts logged under authpriv for user "admin".',
      },
      {
        timestamp: '2026-10-20T08:15:02.190Z',
        evidence_uid: 'EVD-004',
        event: 'Periodic outbound TCP communication initiated to 198.51.100.44:8080 with 85.7ms inter-arrival times.',
      },
    ],
    agent_findings: [
      {
        agent: 'Agent 1: Data Collection Agent',
        finding: 'Extracted 4 discrete telemetry flow and syslog records, verified against local CSV row offsets and SHA-256 digests.',
        status: 'observed',
        evidence_refs: ['EVD-001', 'EVD-002', 'EVD-003', 'EVD-004'],
      },
      {
        agent: 'Agent 2: Intrusion Detection Agent',
        finding: 'Supervised Random Forest baseline classified EVD-001 as DDoS (P=0.96) and EVD-002 as PortScan (P=0.91).',
        status: 'model_predicted',
        evidence_refs: ['EVD-001', 'EVD-002'],
      },
      {
        agent: 'Agent 3: Network Analysis Agent',
        finding: 'Unidirectional transmission confirmed (0 backward packets). Forward packet length mean of 580 bytes demonstrates abnormal payload density.',
        status: 'verified',
        evidence_refs: ['EVD-001'],
      },
      {
        agent: 'Agent 4: Log Investigation Agent',
        finding: 'Authentication failures follow volumetric burst within 7.7 seconds. Temporal association verified; common actor causation unverified.',
        status: 'verified',
        evidence_refs: ['EVD-003'],
      },
      {
        agent: 'Agent 5: Explanation Agent',
        finding: 'SHAP tree attribution identified Flow Bytes/s (+0.38) and SYN Flag (+0.24) as dominant mathematical decision drivers.',
        status: 'ai_interpreted',
        evidence_refs: ['EVD-001'],
      },
      {
        agent: 'Agent 6: Verification Agent',
        finding: 'Flagged potential contradiction on EVD-004: Botnet classification is an unverified hypothesis in the absence of external threat intelligence lookups.',
        status: 'contradicted',
        evidence_refs: ['EVD-004'],
      },
    ],
    evidence_summary: [
      {
        uid: 'EVD-001',
        description: 'DDoS SYN Flood Flow Capture',
        timestamp: '2026-10-20 08:14:22',
        hash: 'sha256-4a5c89f1d2e3b7c8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abc',
      },
      {
        uid: 'EVD-002',
        description: 'PortScan Sequential Probe Capture',
        timestamp: '2026-10-20 08:14:25',
        hash: 'sha256-7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4',
      },
      {
        uid: 'EVD-003',
        description: 'Syslog SSH Authentication Failure Burst',
        timestamp: '2026-10-20 08:14:29',
        hash: 'sha256-9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e',
      },
      {
        uid: 'EVD-004',
        description: 'Outbound TCP Keepalive Signal Capture',
        timestamp: '2026-10-20 08:15:02',
        hash: 'sha256-1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809',
      },
    ],
    limitations:
      'All inferences were calculated from local network flow captures and authentication syslog records. The offline environment precludes dynamic external WHOIS or threat intelligence lookups. Inferences reflect statistical similarity rather than mathematically proven malicious intent.',
    recommendations: [
      'Quarantine endpoint 192.168.1.105 at the switch VLAN level pending manual malware triage.',
      'Rotate credentials for service accounts on bastion host 10.0.0.1.',
      'Capture full PCAP on internal switch port 80 to verify application-layer packet contents.',
      'Deploy egress filtering restricting port 8080 outbound traffic to external destinations.',
    ],
  };

  const handleExportJson = () => {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(sampleReport, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `${sampleReport.report_uid}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  return (
    <div className="p-6 md:p-8 space-y-6 max-w-7xl mx-auto font-sans">
      <IncidentReportViewer
        report={sampleReport}
        onExportPdf={() => window.print()}
        onExportJson={handleExportJson}
      />
    </div>
  );
};
