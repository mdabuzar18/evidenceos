import React from 'react';
import { Sparkles } from 'lucide-react';

export const ExplainabilityPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-soc-textPrimary uppercase tracking-wider flex items-center space-x-2">
            <Sparkles className="w-5 h-5 text-soc-accentTeal" />
            <span>Explainability & SHAP Analytics</span>
          </h2>
          <p className="text-xs text-soc-textSecondary mt-0.5">
            Transparent feature contributions, TreeExplainer values, and scientific interpretability caveats.
          </p>
        </div>
      </div>

      <div className="p-8 rounded-xl bg-soc-card border border-soc-border text-center space-y-3">
        <Sparkles className="w-10 h-10 text-soc-textMuted mx-auto" />
        <h3 className="text-sm font-semibold text-soc-textPrimary">Select an Alert or Model to Inspect Explanations</h3>
        <p className="text-xs text-soc-textSecondary max-w-md mx-auto">
          SHAP explanations illustrate feature importance for model predictions without falsely conflating correlation with malicious causality.
        </p>
      </div>
    </div>
  );
};
