import React from 'react';
import { BrainCircuit } from 'lucide-react';

export const ModelsPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-white uppercase tracking-wider flex items-center space-x-2">
            <BrainCircuit className="w-5 h-5 text-purple-400 drop-shadow-[0_0_8px_rgba(168,85,247,0.8)]" />
            <span>Intrusion Detection Models & Training</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Train baseline classifiers, prevent target leakage, and evaluate held-out confusion matrices.
          </p>
        </div>
      </div>

      <div className="p-12 rounded-2xl glass-card text-center space-y-3">
        <BrainCircuit className="w-12 h-12 text-slate-600 mx-auto" />
        <h3 className="text-sm font-semibold text-slate-200">No Models Trained Yet</h3>
        <p className="text-xs text-slate-400 max-w-md mx-auto">
          Please select a compatible labelled dataset in <span className="text-teal-300 font-medium">Dataset Management</span> to configure training partitions and hyperparameters.
        </p>
      </div>
    </div>
  );
};
