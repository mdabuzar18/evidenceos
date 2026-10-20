import React from 'react';
import { TrendingUp, Cpu, CheckCircle2 } from 'lucide-react';
import { NavTab } from '../layout/Sidebar';

interface TrafficAnalysisPanelProps {
  onNavigate: (tab: NavTab) => void;
}

export const TrafficAnalysisPanel: React.FC<TrafficAnalysisPanelProps> = ({ onNavigate }) => {
  // 12-hour traffic volume bars
  const volumeBars = [
    { hour: '08:00', height: 28, alert: false },
    { hour: '09:00', height: 42, alert: false },
    { hour: '10:00', height: 35, alert: false },
    { hour: '11:00', height: 60, alert: false },
    { hour: '12:00', height: 48, alert: false },
    { hour: '13:00', height: 52, alert: false },
    { hour: '14:00', height: 95, alert: true }, // SYN Flood Burst Spike
    { hour: '15:00', height: 78, alert: true },
    { hour: '16:00', height: 40, alert: false },
    { hour: '17:00', height: 38, alert: false },
    { hour: '18:00', height: 44, alert: false },
    { hour: '19:00', height: 32, alert: false },
  ];

  return (
    <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-5 shadow-lg flex flex-col justify-between h-full">
      <div>
        <div className="flex items-center justify-between border-b border-graphite-750 pb-3">
          <div className="flex items-center space-x-2">
            <TrendingUp className="w-4 h-4 text-cyan-400" />
            <h3 className="font-serif font-bold text-white text-sm">
              Flow Volume Telemetry & Anomaly Spikes
            </h3>
          </div>
          <button
            onClick={() => onNavigate('datasets')}
            className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 cursor-pointer"
          >
            Raw Telemetry &rarr;
          </button>
        </div>

        {/* Hourly Flow Bar Chart */}
        <div className="mt-4 pt-2">
          <div className="flex items-end justify-between h-28 gap-1.5 px-2 bg-graphite-950/60 rounded border border-graphite-800">
            {volumeBars.map((bar, i) => (
              <div key={i} className="flex-1 flex flex-col items-center gap-1 group relative">
                <div
                  className={`w-full rounded-t transition-all duration-300 ${
                    bar.alert
                      ? 'bg-vermilion-500 hover:bg-vermilion-400 shadow-[0_0_8px_rgba(239,68,68,0.5)]'
                      : 'bg-cyan-600/70 hover:bg-cyan-400'
                  }`}
                  style={{ height: `${bar.height}%` }}
                />
                <span className="text-[8px] font-mono text-graphite-500 transform -rotate-45 origin-top-left hidden sm:inline">
                  {bar.hour}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Model Metrics Summary Row */}
        <div className="mt-4 grid grid-cols-2 gap-2 text-xs font-mono">
          <div className="p-2.5 rounded bg-graphite-850 border border-graphite-750">
            <div className="flex items-center space-x-1.5 text-graphite-400 text-[10px]">
              <Cpu className="w-3 h-3 text-olive-400" />
              <span>ACTIVE MODEL:</span>
            </div>
            <div className="mt-1 flex items-baseline justify-between">
              <span className="text-white font-bold">Random Forest</span>
              <span className="text-olive-400 font-semibold text-[11px]">98.4% ROC</span>
            </div>
          </div>

          <div className="p-2.5 rounded bg-graphite-850 border border-graphite-750">
            <div className="flex items-center space-x-1.5 text-graphite-400 text-[10px]">
              <CheckCircle2 className="w-3 h-3 text-cyan-400" />
              <span>TRAIN / TEST SPLIT:</span>
            </div>
            <div className="mt-1 flex items-baseline justify-between">
              <span className="text-white font-bold">Stratified 80/20</span>
              <span className="text-cyan-300 font-semibold text-[11px]">Zero Leakage</span>
            </div>
          </div>
        </div>
      </div>

      <div className="mt-4 pt-3 border-t border-graphite-750/80 flex items-center justify-between text-[11px] font-mono text-graphite-400">
        <span>Anomaly Window: 14:00 - 15:30 UTC</span>
        <button
          onClick={() => onNavigate('models')}
          className="text-cyan-400 hover:underline"
        >
          Model Insights &rarr;
        </button>
      </div>
    </div>
  );
};
