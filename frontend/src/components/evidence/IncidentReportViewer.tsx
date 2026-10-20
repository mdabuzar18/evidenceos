import React from 'react';
import {
  FileDown,
  Printer,
  ShieldCheck,
  AlertTriangle,
  FileText,
  Clock,
  Layers,
  CheckCircle2,
} from 'lucide-react';
import { VerificationStatus } from './VerificationStatus';

export interface IncidentReportData {
  id: string;
  report_uid: string;
  case_id: string;
  title: string;
  created_at: string;
  status: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  executive_summary: string;
  dataset_source: string;
  model_version: string;
  evidence_summary: {
    uid: string;
    description: string;
    timestamp: string;
    hash: string;
  }[];
  agent_findings: {
    agent: string;
    finding: string;
    status: string;
    evidence_refs: string[];
  }[];
  timeline: {
    timestamp: string;
    event: string;
    evidence_uid: string;
  }[];
  limitations: string;
  recommendations: string[];
}

interface IncidentReportViewerProps {
  report: IncidentReportData;
  onExportPdf?: () => void;
  onExportJson?: () => void;
}

export const IncidentReportViewer: React.FC<IncidentReportViewerProps> = ({
  report,
  onExportPdf,
  onExportJson,
}) => {
  return (
    <div className="bg-[#fcfbf9] text-stone-900 border border-[#e7e3dc] rounded-lg shadow-2xl max-w-4xl mx-auto overflow-hidden font-sans print:border-none print:shadow-none print:bg-white">
      {/* Top Document Action Bar */}
      <div className="bg-[#f4efe6] border-b border-[#e2dcd2] px-6 py-3 flex items-center justify-between print:hidden">
        <div className="flex items-center space-x-2 font-mono text-xs text-stone-600">
          <FileText className="w-4 h-4 text-stone-500" />
          <span>FORMAL FORENSIC CASE REPORT · {report.report_uid}</span>
        </div>

        <div className="flex items-center space-x-2.5">
          <button
            onClick={() => window.print()}
            className="px-3 py-1 bg-white hover:bg-stone-50 border border-stone-300 rounded text-xs font-sans text-stone-700 flex items-center space-x-1 cursor-pointer"
          >
            <Printer className="w-3.5 h-3.5" />
            <span>Print</span>
          </button>
          {onExportJson && (
            <button
              onClick={onExportJson}
              className="px-3 py-1 bg-white hover:bg-stone-50 border border-stone-300 rounded text-xs font-mono text-stone-700 flex items-center space-x-1 cursor-pointer"
            >
              <FileDown className="w-3.5 h-3.5" />
              <span>Export JSON</span>
            </button>
          )}
          {onExportPdf && (
            <button
              onClick={onExportPdf}
              className="px-3 py-1 bg-stone-900 hover:bg-stone-800 text-white rounded text-xs font-sans font-medium flex items-center space-x-1 cursor-pointer"
            >
              <FileDown className="w-3.5 h-3.5" />
              <span>Export PDF</span>
            </button>
          )}
        </div>
      </div>

      {/* Document Body (Ivory Paper Format) */}
      <div className="p-8 md:p-12 space-y-8 bg-ivory-50 text-stone-900">
        {/* Document Header */}
        <div className="border-b-2 border-stone-800 pb-6 space-y-3">
          <div className="flex items-start justify-between">
            <div>
              <span className="text-[10px] font-mono tracking-widest uppercase text-stone-500 font-bold block">
                EVIDENCEOS INCIDENT INVESTIGATION DOSSIER
              </span>
              <h1 className="text-2xl font-serif font-extrabold text-stone-900 tracking-tight mt-1">
                {report.title}
              </h1>
            </div>

            <div className="text-right font-mono text-xs text-stone-600">
              <div className="font-bold text-stone-900">{report.case_id}</div>
              <div>Report Date: {new Date(report.created_at).toLocaleDateString()}</div>
              <div>Classification: RESTRICTED</div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-2 text-xs font-mono text-stone-600">
            <span>Severity: <strong className="text-stone-900 uppercase">{report.severity}</strong></span>
            <span>·</span>
            <span>Dataset Source: <strong>{report.dataset_source}</strong></span>
            <span>·</span>
            <span>Detection Model: <strong>{report.model_version}</strong></span>
            <span>·</span>
            <VerificationStatus status={report.status} size="sm" />
          </div>
        </div>

        {/* 1. Executive Summary */}
        <section className="space-y-2">
          <h2 className="text-xs font-mono uppercase tracking-wider font-bold text-stone-500 border-b border-stone-200 pb-1">
            1. Executive Summary
          </h2>
          <p className="text-sm font-serif leading-relaxed text-stone-800">
            {report.executive_summary}
          </p>
        </section>

        {/* 2. Chronological Timeline */}
        <section className="space-y-2.5">
          <h2 className="text-xs font-mono uppercase tracking-wider font-bold text-stone-500 border-b border-stone-200 pb-1">
            2. Correlated Event Timeline
          </h2>
          <div className="border border-stone-200 rounded overflow-hidden">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-stone-100 text-stone-700 text-[10px] uppercase border-b border-stone-200">
                <tr>
                  <th className="p-2.5 w-32">Timestamp</th>
                  <th className="p-2.5 w-28">Evidence UID</th>
                  <th className="p-2.5">Forensic Event Narrative</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-stone-200 bg-white">
                {report.timeline.map((item, idx) => (
                  <tr key={idx}>
                    <td className="p-2.5 text-stone-600">{new Date(item.timestamp).toLocaleTimeString()}</td>
                    <td className="p-2.5 font-bold text-stone-900">{item.evidence_uid}</td>
                    <td className="p-2.5 text-stone-800 font-sans">{item.event}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* 3. Multi-Agent Validated Findings */}
        <section className="space-y-2.5">
          <h2 className="text-xs font-mono uppercase tracking-wider font-bold text-stone-500 border-b border-stone-200 pb-1">
            3. Multi-Agent Analytical Findings & Evidence Mapping
          </h2>
          <div className="space-y-3">
            {report.agent_findings.map((f, idx) => (
              <div key={idx} className="p-3 bg-white rounded border border-stone-200 space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono font-bold text-stone-900">{f.agent}</span>
                  <VerificationStatus status={f.status} size="sm" />
                </div>
                <p className="text-xs text-stone-700 font-sans leading-normal">
                  {f.finding}
                </p>
                <div className="flex items-center space-x-1.5 font-mono text-[10px] text-stone-500 pt-1">
                  <span>Supporting Evidence:</span>
                  {f.evidence_refs.map((ref) => (
                    <span key={ref} className="px-1.5 py-0.2 rounded bg-stone-100 border border-stone-200 text-stone-800 font-bold">
                      {ref}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* 4. Evidence Integrity Register */}
        <section className="space-y-2.5">
          <h2 className="text-xs font-mono uppercase tracking-wider font-bold text-stone-500 border-b border-stone-200 pb-1">
            4. Verified Evidence Register & Cryptographic Integrity
          </h2>
          <div className="border border-stone-200 rounded overflow-hidden">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-stone-100 text-stone-700 text-[10px] uppercase border-b border-stone-200">
                <tr>
                  <th className="p-2">UID</th>
                  <th className="p-2">Observed Event</th>
                  <th className="p-2">SHA-256 Digest</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-stone-200 bg-white">
                {report.evidence_summary.map((ev) => (
                  <tr key={ev.uid}>
                    <td className="p-2 font-bold text-stone-900">{ev.uid}</td>
                    <td className="p-2 text-stone-700 font-sans">{ev.description}</td>
                    <td className="p-2 text-stone-500 text-[10px] truncate max-w-xs">{ev.hash}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* 5. Limitations & Caveats */}
        <section className="space-y-2">
          <h2 className="text-xs font-mono uppercase tracking-wider font-bold text-stone-500 border-b border-stone-200 pb-1">
            5. Investigative Limitations & Epistemic Boundaries
          </h2>
          <div className="p-3 bg-stone-100/70 border border-stone-200 rounded text-xs text-stone-700 font-sans leading-relaxed">
            {report.limitations}
          </div>
        </section>

        {/* 6. Recommended Next Steps */}
        <section className="space-y-2">
          <h2 className="text-xs font-mono uppercase tracking-wider font-bold text-stone-500 border-b border-stone-200 pb-1">
            6. Prescribed Remediation & Investigative Next Steps
          </h2>
          <ol className="list-decimal pl-5 space-y-1.5 text-xs text-stone-800 font-sans">
            {report.recommendations.map((rec, idx) => (
              <li key={idx} className="leading-relaxed">
                {rec}
              </li>
            ))}
          </ol>
        </section>

        {/* Sign-Off Footer */}
        <div className="pt-8 border-t border-stone-300 grid grid-cols-2 gap-8 text-xs font-mono text-stone-600">
          <div>
            <div className="border-b border-stone-400 pb-1 font-bold text-stone-900">
              Dr. Marcus Vance, CISSP
            </div>
            <div className="text-[10px] text-stone-500 mt-1">Lead Forensic Investigator</div>
          </div>
          <div>
            <div className="border-b border-stone-400 pb-1 font-bold text-stone-900">
              Multi-Agent Verification Engine v1.0
            </div>
            <div className="text-[10px] text-stone-500 mt-1">Algorithmic Consistency Validated</div>
          </div>
        </div>
      </div>
    </div>
  );
};
