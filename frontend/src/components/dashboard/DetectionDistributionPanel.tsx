import React from 'react';
import { BarChart2, ShieldAlert } from 'lucide-react';
import { NavTab } from '../layout/Sidebar';

interface DetectionDistributionPanelProps {
  onNavigate: (tab: NavTab) => void;
}

export const DetectionDistributionPanel: React.FC<DetectionDistributionPanelProps> = ({ onNavigate }) => {
  const categories = [
    { name: 'DDoS / SYN Flood Burst', count: 8, pct: 44, color: 'bg-vermilion-500', tag: 'CRITICAL' },
    { name: 'Network Port Reconnaissance', count: 5, pct: 28, color: 'bg-amber-500', tag: 'HIGH' },
    { name: 'SSH Brute-Force Authentication', count: 3, pct: 17, color: 'bg-yellow-500', tag: 'MEDIUM' },
    { name: 'Remote C2 Beaconing Signal', count: 2, pct: 11, color: 'bg-vermilion-600', tag: 'CRITICAL' },
  ];

  return (
    <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-5 shadow-lg flex flex-col justify-between h-full">
      <div>
        <div className="flex items-center justify-between border-b border-graphite-750 pb-3">
          <div className="flex items-center space-x-2">
            <BarChart2 className="w-4 h-4 text-cyan-400" />
            <h3 className="font-serif font-bold text-white text-sm">
              Detection Distribution by Threat Category
            </h3>
          </div>
          <button
            onClick={() => onNavigate('alerts')}
            className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 cursor-pointer"
          >
            View All Detections &rarr;
          </button>
        </div>

        <div className="mt-4 space-y-3.5">
          {categories.map((cat, idx) => (
            <div key={idx} className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <div className="flex items-center space-x-2">
                  <span className="font-mono text-slate-200">{cat.name}</span>
                  <span className="text-[9px] font-mono px-1.5 py-0.2 rounded bg-graphite-800 text-graphite-400 border border-graphite-700">
                    {cat.tag}
                  </span>
                </div>
                <span className="font-mono font-bold text-white">
                  {cat.count} <span className="text-graphite-400 font-normal">({cat.pct}%)</span>
                </span>
              </div>
              <div className="h-2 bg-graphite-800 rounded-full overflow-hidden">
                <div
                  className={`h-full ${cat.color} rounded-full transition-all duration-500`}
                  style={{ width: `${cat.pct}%` }}
                />
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="mt-4 pt-3 border-t border-graphite-750/80 flex items-center justify-between text-[11px] font-mono text-graphite-400">
        <span>Verified Ground-Truth Sample: 18 Events</span>
        <span className="text-olive-400 font-semibold">Zero Label Leakage</span>
      </div>
    </div>
  );
};
