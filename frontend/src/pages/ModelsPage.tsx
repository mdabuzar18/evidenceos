import React from 'react';
import { BrainCircuit } from 'lucide-react';

export const ModelsPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-soc-textPrimary uppercase tracking-wider flex items-center space-x-2">
            <BrainCircuit className="w-5 h-5 text-purple-400" />
            <span>Intrusion Detection Models & Training</span>
          </h2>
          <p className="text-xs text-soc-textSecondary mt-0.5">
            Train baseline classifiers, prevent target leakage, and evaluate held-out confusion matrices.
          </p>
        </div>
      </div>

      <div className="p-8 rounded-xl bg-soc-card border border-soc-border text-center space-y-3">
        <BrainCircuit className="w-10 h-10 text-soc-textMuted mx-auto" />
        <h3 className="text-sm font-semibold text-soc-textPrimary">No Models Trained Yet</h3>
        <p className="text-xs text-soc-textSecondary max-w-md mx-auto">
          Please upload and validate a labelled CSV dataset first in <span className="text-soc-accentTeal">Dataset Management</span>.
        </p>
      </div>
    </div>
  );
};
