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
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-stone-200">
        <div>
          <span className="text-[10px] font-mono tracking-widest uppercase text-stone-500 font-bold block">
            EVIDENCEOS WORKBENCH · EXPLAINABILITY
          </span>
          <h1 className="text-2xl font-serif font-extrabold text-stone-900 tracking-tight mt-1">
            SHAP Feature Attributions & Epistemic Limitations
          </h1>
          <p className="text-xs text-stone-600 mt-1">
            Inspect individual prediction drivers with TreeExplainer attributions and strict disclaimers distinguishing statistical correlation from malicious intent.
          </p>
        </div>

        <div className="flex items-center space-x-2 font-mono text-xs">
          <span className="text-stone-500">Inspecting Event:</span>
          <select
            value={selectedEventUid}
            onChange={(e) => setSelectedEventUid(e.target.value)}
            className="px-2.5 py-1 bg-stone-50 border border-stone-300 rounded font-bold text-stone-900"
          >
            <option value="EVD-001">EVD-001 (DDoS Flow Burst)</option>
            <option value="EVD-002">EVD-002 (PortScan Probe)</option>
            <option value="EVD-004">EVD-004 (Outbound Keepalive)</option>
          </select>
        </div>
      </div>

      {/* Critical Epistemic Caveat Banner */}
      <div className="bg-amber-50 border border-amber-200 rounded-lg p-4 text-xs text-amber-900 space-y-1.5 shadow-xs">
        <div className="flex items-center space-x-2 font-bold text-amber-800">
          <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0" />
          <span>Epistemic Boundary Notice: Correlation vs. Malicious Intent</span>
        </div>
        <p className="text-[11px] text-amber-800 leading-relaxed font-sans">
          SHAP feature contributions quantify how strongly specific numerical values shifted the decision boundary of a trained classifier. <strong>High feature contribution is not mathematical proof of malicious attacker intent, nor does it establish physical compromise.</strong> It reflects statistical similarity to training benchmarks (e.g. CICIDS2017). Human analyst adjudication is mandatory.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Prediction Profile Card (4 of 12 cols) */}
        <div className="lg:col-span-4 space-y-4">
          <div className="bg-white border border-stone-200 rounded-lg p-5 shadow-xs space-y-4">
            <h3 className="text-xs font-serif font-bold text-stone-900 uppercase tracking-wider">
              Classifier Decision Summary
            </h3>

            <div className="space-y-3 font-mono text-xs">
              <div className="p-3 bg-stone-50 rounded border border-stone-200">
                <span className="text-stone-400 block text-[9px] uppercase font-sans">Predicted Classification</span>
                <span className="text-lg font-bold text-stone-900">DDoS Volume Surge</span>
              </div>

              <div className="p-3 bg-stone-50 rounded border border-stone-200 space-y-2">
                <ConfidenceIndicator score={0.96} label="Calibrated Posterior Score" showDisclaimer={true} />
              </div>

              <div className="p-3 bg-stone-50 rounded border border-stone-200 space-y-1 text-stone-600 text-[11px]">
                <div className="flex justify-between">
                  <span>Model Architecture:</span>
                  <strong className="text-stone-900 font-bold">Random Forest</strong>
                </div>
                <div className="flex justify-between">
                  <span>Tree Estimators:</span>
                  <strong className="text-stone-900">100 Trees</strong>
                </div>
                <div className="flex justify-between">
                  <span>Explainer Engine:</span>
                  <strong className="text-stone-900">SHAP TreeExplainer</strong>
                </div>
                <div className="flex justify-between">
                  <span>Background Samples:</span>
                  <strong className="text-stone-900">100 Background Flows</strong>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Feature Contribution Breakdown (8 of 12 cols) */}
        <div className="lg:col-span-8 space-y-4">
          <div className="bg-white border border-stone-200 rounded-lg p-5 shadow-xs space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-stone-200">
              <div>
                <h3 className="text-xs font-serif font-bold text-stone-900 uppercase tracking-wider">
                  SHAP Attributions for {selectedEventUid}
                </h3>
                <p className="text-xs text-stone-500 font-sans mt-0.5">
                  Marginal contribution of each observed telemetry feature to the model's final log-odds output.
                </p>
              </div>
              <span className="text-[10px] font-mono text-stone-500 bg-stone-100 px-2 py-0.5 rounded border border-stone-200 font-bold">
                Additive Explanations
              </span>
            </div>

            {/* Visual SHAP Bars */}
            <div className="space-y-3 font-mono text-xs">
              {featureAttributions.map((item) => {
                const isPositive = item.shapValue > 0;
                const barWidth = `${Math.min(Math.abs(item.shapValue) * 200, 100)}%`;
                return (
                  <div key={item.feature} className="p-3 bg-stone-50 rounded border border-stone-200 space-y-1.5">
                    <div className="flex items-center justify-between font-bold">
                      <span className="text-stone-900">{item.feature}</span>
                      <span className="text-stone-600">{item.value}</span>
                    </div>

                    <div className="flex items-center space-x-3">
                      <div className="flex-1 bg-stone-200 h-2 rounded-full overflow-hidden flex">
                        <div
                          className={`h-full ${isPositive ? 'bg-vermilion-700 ml-auto' : 'bg-blue-700'}`}
                          style={{ width: barWidth }}
                        />
                      </div>
                      <span className={`w-16 text-right font-bold ${isPositive ? 'text-vermilion-800' : 'text-blue-800'}`}>
                        {item.shapValue > 0 ? `+${item.shapValue.toFixed(2)}` : item.shapValue.toFixed(2)}
                      </span>
                    </div>

                    <div className="text-[10px] text-stone-500 font-sans">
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
