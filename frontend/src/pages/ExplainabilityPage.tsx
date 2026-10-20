import React, { useState } from 'react';
import {
  Sparkles,
  AlertTriangle,
  Info,
  CheckCircle2,
  HelpCircle,
  Hash,
  Database,
  ArrowRight,
} from 'lucide-react';
import { ConfidenceIndicator } from '../components/evidence/ConfidenceIndicator';

export const ExplainabilityPage: React.FC = () => {
  const [selectedEventUid, setSelectedEventUid] = useState<string>('EVD-001');

  const featureAttributions = [
    { feature: 'Flow Bytes/s', value: '58,000 B/s', shapValue: +0.38, impact: 'High positive push toward DDoS' },
    { feature: 'SYN Flag Count', value: '1', shapValue: +0.24, impact: 'Flagged synchronization initiation' },
    { feature: 'Total Length of Fwd Packets', value: '14,500 bytes', shapValue: +0.18, impact: 'Dense forward byte transfer' },
    { feature: 'Flow Duration', value: '250,000 µs', shapValue: +0.12, impact: 'Short burst timescale' },
    { feature: 'ACK Flag Count', value: '0', shapValue: +0.09, impact: 'Absence of bidirectional handshake' },
    { feature: 'Destination Port', value: '80', shapValue: -0.05, impact: 'Standard HTTP service port' },
  ];

  return (
    <div className="p-6 md:p-8 space-y-6 max-w-7xl mx-auto font-sans">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-graphite-750">
        <div>
          <span className="text-[10px] font-mono tracking-widest uppercase text-cyan-400 font-bold block">
            EVIDENCEOS WORKBENCH · EXPLAINABILITY & SHAP
          </span>
          <h1 className="text-2xl font-serif font-black text-white tracking-tight mt-1">
            SHAP Feature Attributions & Epistemic Limitations
          </h1>
          <p className="text-xs text-graphite-400 mt-1">
            Inspect individual prediction drivers with TreeExplainer attributions and strict disclaimers distinguishing statistical correlation from malicious intent.
          </p>
        </div>

        <div className="flex items-center space-x-2 font-mono text-xs">
          <span className="text-graphite-400">Inspecting Event:</span>
          <select
            value={selectedEventUid}
            onChange={(e) => setSelectedEventUid(e.target.value)}
            className="px-2.5 py-1 bg-graphite-950 border border-graphite-700 rounded font-bold text-cyan-300"
          >
            <option value="EVD-001">EVD-001 (DDoS Flow Burst)</option>
            <option value="EVD-002">EVD-002 (PortScan Probe)</option>
            <option value="EVD-004">EVD-004 (Outbound Keepalive)</option>
          </select>
        </div>
      </div>

      {/* Critical Epistemic Caveat Banner */}
      <div className="bg-amber-500/15 border border-amber-500/30 rounded-lg p-4 text-xs text-amber-200 space-y-1.5 shadow-xs">
        <div className="flex items-center space-x-2 font-bold text-amber-400">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
          <span>Epistemic Boundary Notice: Correlation vs. Malicious Intent</span>
        </div>
        <p className="text-[11px] text-amber-200 leading-relaxed font-sans">
          SHAP feature contributions quantify how strongly specific numerical values shifted the decision boundary of a trained classifier. <strong className="text-white">High feature contribution is not mathematical proof of malicious attacker intent, nor does it establish physical compromise.</strong> It reflects statistical similarity to training benchmarks (e.g. CICIDS2017). Human analyst adjudication is mandatory.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Prediction Profile Card (4 of 12 cols) */}
        <div className="lg:col-span-4 space-y-4">
          <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-5 shadow-xs space-y-4">
            <h3 className="text-xs font-serif font-bold text-white uppercase tracking-wider">
              Classifier Decision Summary
            </h3>

            <div className="space-y-3 font-mono text-xs">
              <div className="p-3 bg-graphite-950 rounded border border-graphite-750">
                <span className="text-graphite-500 block text-[9px] uppercase font-sans">Predicted Classification</span>
                <span className="text-lg font-bold text-cyan-300">DDoS Volume Surge</span>
              </div>

              <div className="p-3 bg-graphite-950 rounded border border-graphite-750 space-y-2">
                <ConfidenceIndicator score={0.96} label="Calibrated Posterior Score" showDisclaimer={true} />
              </div>

              <div className="p-3 bg-graphite-950 rounded border border-graphite-750 space-y-1 text-graphite-400 text-[11px]">
                <div className="flex justify-between">
                  <span>Model Architecture:</span>
                  <strong className="text-slate-200 font-bold">Random Forest</strong>
                </div>
                <div className="flex justify-between">
                  <span>Tree Estimators:</span>
                  <strong className="text-slate-200">100 Trees</strong>
                </div>
                <div className="flex justify-between">
                  <span>Explainer Engine:</span>
                  <strong className="text-slate-200">SHAP TreeExplainer</strong>
                </div>
                <div className="flex justify-between">
                  <span>Background Samples:</span>
                  <strong className="text-slate-200">100 Background Flows</strong>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Feature Contribution Breakdown (8 of 12 cols) */}
        <div className="lg:col-span-8 space-y-4">
          <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg p-5 shadow-xs space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-graphite-750">
              <div>
                <h3 className="text-xs font-serif font-bold text-white uppercase tracking-wider">
                  SHAP Attributions for {selectedEventUid}
                </h3>
                <p className="text-xs text-graphite-400 font-sans mt-0.5">
                  Marginal contribution of each observed telemetry feature to the model's final log-odds output.
                </p>
              </div>
              <span className="text-[10px] font-mono text-cyan-400 bg-cyan-950/60 px-2 py-0.5 rounded border border-cyan-500/30 font-bold">
                Additive Explanations
              </span>
            </div>

            {/* Visual SHAP Bars */}
            <div className="space-y-3 font-mono text-xs">
              {featureAttributions.map((item) => {
                const isPositive = item.shapValue > 0;
                const barWidth = `${Math.min(Math.abs(item.shapValue) * 200, 100)}%`;
                return (
                  <div key={item.feature} className="p-3 bg-graphite-950 rounded border border-graphite-750 space-y-1.5">
                    <div className="flex items-center justify-between font-bold">
                      <span className="text-slate-200">{item.feature}</span>
                      <span className="text-cyan-300">{item.value}</span>
                    </div>

                    <div className="flex items-center space-x-3">
                      <div className="flex-1 bg-graphite-800 h-2 rounded-full overflow-hidden flex">
                        <div
                          className={`h-full ${isPositive ? 'bg-vermilion-500 ml-auto' : 'bg-cyan-500'}`}
                          style={{ width: barWidth }}
                        />
                      </div>
                      <span className={`w-16 text-right font-bold ${isPositive ? 'text-vermilion-400' : 'text-cyan-400'}`}>
                        {item.shapValue > 0 ? `+${item.shapValue.toFixed(2)}` : item.shapValue.toFixed(2)}
                      </span>
                    </div>

                    <div className="text-[10px] text-graphite-400 font-sans">
                      {item.impact}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
