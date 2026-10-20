import React from 'react';
import { Sparkles } from 'lucide-react';

export const ExplainabilityPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-white uppercase tracking-wider flex items-center space-x-2">
            <Sparkles className="w-5 h-5 text-teal-400 drop-shadow-[0_0_8px_rgba(20,184,166,0.8)]" />
            <span>Explainability & SHAP Analytics</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Transparent feature contributions, TreeExplainer values, and scientific interpretability caveats.
          </p>
        </div>
      </div>

      <div className="p-12 rounded-2xl glass-card text-center space-y-3">
        <Sparkles className="w-12 h-12 text-slate-600 mx-auto" />
        <h3 className="text-sm font-semibold text-slate-200">Select an Alert or Model to Inspect Explanations</h3>
        <p className="text-xs text-slate-400 max-w-md mx-auto">
          SHAP explanations illustrate feature importance for model predictions without falsely conflating correlation with malicious causality.
        </p>
      </div>
    </div>
  );
};
