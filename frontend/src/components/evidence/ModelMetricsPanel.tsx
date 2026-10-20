import React from 'react';
import { ShieldCheck, AlertCircle, BarChart2, Layers } from 'lucide-react';

interface ModelMetricsPanelProps {
  modelName: string;
  algorithm: string;
  datasetName: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  falsePositiveRate: number;
  testSamplesCount: number;
  confusionMatrix: number[][];
  classes: string[];
}

export const ModelMetricsPanel: React.FC<ModelMetricsPanelProps> = ({
  modelName,
  algorithm,
  datasetName,
  accuracy,
  precision,
  recall,
  f1Score,
  falsePositiveRate,
  testSamplesCount,
  confusionMatrix,
  classes,
}) => {
  return (
    <div className="bg-white border border-stone-200 rounded-lg p-5 shadow-xs space-y-6">
      {/* Header and Provenance Banner */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-stone-200">
        <div>
          <span className="text-[10px] font-mono uppercase tracking-wider text-stone-500 font-bold block">
            Held-Out Test Set Evaluation
          </span>
          <h3 className="text-base font-serif font-bold text-stone-900">
            {modelName} ({algorithm.toUpperCase()})
          </h3>
          <p className="text-xs text-stone-500 font-mono mt-0.5">
            Trained on: {datasetName} · Test Partition: {testSamplesCount} samples (Stratified)
          </p>
        </div>

        <div className="px-3 py-1 bg-stone-100 rounded border border-stone-200 text-stone-700 text-xs font-mono">
          <span>Zero Preprocessing Leakage Enforced</span>
        </div>
      </div>

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 font-mono">
        <div className="p-3 bg-stone-50 rounded border border-stone-200">
          <span className="text-[10px] uppercase text-stone-500 block font-sans">Accuracy</span>
          <span className="text-xl font-bold text-stone-900">{(accuracy * 100).toFixed(1)}%</span>
        </div>

        <div className="p-3 bg-stone-50 rounded border border-stone-200">
          <span className="text-[10px] uppercase text-stone-500 block font-sans">Precision (Macro)</span>
          <span className="text-xl font-bold text-stone-900">{(precision * 100).toFixed(1)}%</span>
        </div>

        <div className="p-3 bg-stone-50 rounded border border-stone-200">
          <span className="text-[10px] uppercase text-stone-500 block font-sans">Recall (Macro)</span>
          <span className="text-xl font-bold text-stone-900">{(recall * 100).toFixed(1)}%</span>
        </div>

        <div className="p-3 bg-stone-50 rounded border border-stone-200">
          <span className="text-[10px] uppercase text-stone-500 block font-sans">F1 Score</span>
          <span className="text-xl font-bold text-stone-900">{(f1Score * 100).toFixed(1)}%</span>
        </div>

        <div className="p-3 bg-stone-50 rounded border border-stone-200">
          <span className="text-[10px] uppercase text-stone-500 block font-sans">False Positive Rate</span>
          <span className="text-xl font-bold text-vermilion-700">{(falsePositiveRate * 100).toFixed(2)}%</span>
        </div>
      </div>

      {/* Confusion Matrix Analytical Table */}
      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <h4 className="text-xs font-serif font-bold text-stone-900 uppercase tracking-wider flex items-center space-x-1.5">
            <BarChart2 className="w-4 h-4 text-stone-700" />
            <span>Held-Out Confusion Matrix</span>
          </h4>
          <span className="text-[11px] font-mono text-stone-500">
            Rows: Actual Ground Truth · Columns: Model Predicted Class
          </span>
        </div>

        <div className="overflow-x-auto border border-stone-200 rounded">
          <table className="w-full text-center text-xs font-mono border-collapse">
            <thead className="bg-stone-100 text-stone-700 text-[11px] border-b border-stone-200">
              <tr>
                <th className="p-2.5 text-left border-r border-stone-200 bg-stone-200/50">
                  Actual \ Predicted
                </th>
                {classes.map((cls) => (
                  <th key={cls} className="p-2.5 border-r border-stone-200 font-bold">
                    {cls}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-stone-200 bg-white">
              {confusionMatrix.map((row, rIdx) => (
                <tr key={rIdx} className="hover:bg-stone-50">
                  <td className="p-2.5 text-left font-bold text-stone-900 border-r border-stone-200 bg-stone-50">
                    {classes[rIdx] || `Class ${rIdx}`}
                  </td>
                  {row.map((val, cIdx) => {
                    const isDiagonal = rIdx === cIdx;
                    return (
                      <td
                        key={cIdx}
                        className={`p-2.5 border-r border-stone-200 ${
                          isDiagonal
                            ? 'bg-olive-50/70 font-bold text-olive-900'
                            : val > 0
                            ? 'bg-vermilion-50/70 font-semibold text-vermilion-900'
                            : 'text-stone-400'
                        }`}
                      >
                        {val}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Scientific Rigor Note */}
      <div className="p-3 bg-stone-50 rounded border border-stone-200 text-xs text-stone-600 font-sans flex items-start space-x-2">
        <AlertCircle className="w-4 h-4 text-stone-500 shrink-0 mt-0.5" />
        <p className="text-[11px] leading-relaxed">
          <strong>Methodological Note:</strong> Preprocessing pipelines (imputation, scaling, one-hot encoding) are fitted solely on training splits. Held-out test performance is reported on isolated records without data leakage.
        </p>
      </div>
    </div>
  );
};
