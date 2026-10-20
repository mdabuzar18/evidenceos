import React from 'react';
import { Radio, ArrowUpRight, CheckCircle2, AlertTriangle, ShieldAlert } from 'lucide-react';
import { NavTab } from '../layout/Sidebar';

interface TelemetryStreamPanelProps {
  onNavigate: (tab: NavTab) => void;
}

export const TelemetryStreamPanel: React.FC<TelemetryStreamPanelProps> = ({ onNavigate }) => {
  const recentEvents = [
    {
      uid: 'EVD-001',
      timestamp: '08:14:22.105',
      src: '192.168.1.105',
      dst: '10.0.0.1:80',
      type: 'TCP SYN Flood Burst',
      severity: 'high' as const,
      modelConf: '96%',
      status: 'verified',
    },
    {
      uid: 'EVD-002',
      timestamp: '08:14:25.412',
      src: '192.168.1.105',
      dst: '10.0.0.1:80',
      type: 'Sequential Port Probing',
      severity: 'medium' as const,
      modelConf: '91%',
      status: 'verified',
    },
    {
      uid: 'EVD-003',
      timestamp: '08:14:31.890',
      src: '192.168.1.105',
      dst: '10.0.0.2:22',
      type: 'SSH Root Brute-Force Auth',
      severity: 'high' as const,
      modelConf: '94%',
      status: 'verified',
    },
    {
      uid: 'EVD-004',
      timestamp: '08:15:02.044',
      src: '10.0.0.1',
      dst: '198.51.100.44:8080',
      type: 'Periodic Beaconing Signal',
      severity: 'critical' as const,
      modelConf: '89%',
      status: 'unverified',
    },
  ];

  return (
    <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-5 shadow-lg w-full">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-4 border-b border-graphite-750 gap-2">
        <div className="flex items-center space-x-2">
          <Radio className="w-4 h-4 text-cyan-400" />
          <h3 className="font-serif font-bold text-white text-sm">
            Real-Time Verified Telemetry & Incident Event Stream
          </h3>
        </div>
        <button
          onClick={() => onNavigate('investigation')}
          className="text-xs font-mono text-cyan-400 hover:text-cyan-300 flex items-center space-x-1 cursor-pointer self-start sm:self-auto"
        >
          <span>Correlate in Investigation Studio</span>
          <ArrowUpRight className="w-3.5 h-3.5" />
        </button>
      </div>

      <div className="mt-4 overflow-x-auto">
        <table className="w-full text-left text-xs font-mono">
          <thead>
            <tr className="border-b border-graphite-800 text-[10px] text-graphite-400 uppercase tracking-wider">
              <th className="pb-2.5">UID</th>
              <th className="pb-2.5">Time (UTC)</th>
              <th className="pb-2.5">Source Entity</th>
              <th className="pb-2.5">Target Entity</th>
              <th className="pb-2.5">Threat Classification</th>
              <th className="pb-2.5">ML Conf.</th>
              <th className="pb-2.5">Status</th>
              <th className="pb-2.5 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-graphite-800/60">
            {recentEvents.map((evt) => (
              <tr key={evt.uid} className="hover:bg-graphite-850/60 transition group">
                <td className="py-2.5 font-bold text-cyan-400">{evt.uid}</td>
                <td className="py-2.5 text-graphite-400">{evt.timestamp}</td>
                <td className="py-2.5 text-slate-200">{evt.src}</td>
                <td className="py-2.5 text-slate-200">{evt.dst}</td>
                <td className="py-2.5">
                  <span
                    className={`inline-block px-2 py-0.5 rounded text-[10px] font-bold ${
                      evt.severity === 'critical'
                        ? 'bg-vermilion-500/20 text-vermilion-300 border border-vermilion-500/40'
                        : evt.severity === 'high'
                        ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                        : 'bg-yellow-500/20 text-yellow-300 border border-yellow-500/40'
                    }`}
                  >
                    {evt.type}
                  </span>
                </td>
                <td className="py-2.5 text-olive-400 font-semibold">{evt.modelConf}</td>
                <td className="py-2.5">
                  {evt.status === 'verified' ? (
                    <span className="flex items-center space-x-1 text-olive-400 text-[10px]">
                      <CheckCircle2 className="w-3 h-3" />
                      <span>Verified</span>
                    </span>
                  ) : (
                    <span className="flex items-center space-x-1 text-amber-400 text-[10px]">
                      <AlertTriangle className="w-3 h-3" />
                      <span>Hypothesis</span>
                    </span>
                  )}
                </td>
                <td className="py-2.5 text-right">
                  <button
                    onClick={() => onNavigate('investigation')}
                    className="text-graphite-400 hover:text-cyan-300 text-[11px] underline cursor-pointer"
                  >
                    Inspect
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
