import React from 'react';
import { Info } from 'lucide-react';

interface ConfidenceIndicatorProps {
  score: number | null | undefined;
  label?: string;
  showDisclaimer?: boolean;
}

export const ConfidenceIndicator: React.FC<ConfidenceIndicatorProps> = ({
  score,
  label = 'Model Confidence',
  showDisclaimer = false,
}) => {
  if (score === null || score === undefined) {
    return <span className="text-xs text-stone-400 font-mono">N/A</span>;
  }

  const pct = Math.min(Math.max(Math.round(score * 100), 0), 100);

  // Qualitative tier
  let tier = 'Low Score';
  let barColor = 'bg-stone-400';
  if (pct >= 85) {
    tier = 'High Statistical Confidence';
    barColor = 'bg-stone-900';
  } else if (pct >= 60) {
    tier = 'Moderate Score';
    barColor = 'bg-stone-600';
  }

  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between text-xs">
        <span className="text-stone-600 font-medium flex items-center space-x-1">
          <span>{label}</span>
          {showDisclaimer && (
            <span
              title="Confidence represents model posterior probabilities on historical training features. It does not constitute proof of malicious intent or causation."
              className="cursor-help text-stone-400 hover:text-stone-600"
            >
              <Info className="w-3 h-3" />
            </span>
          )}
        </span>
        <span className="font-mono font-bold text-stone-900">{pct}%</span>
      </div>

      <div className="w-full bg-stone-200 h-1.5 rounded-full overflow-hidden">
        <div
          className={`h-full ${barColor} transition-all duration-300`}
          style={{ width: `${pct}%` }}
        />
      </div>

      <div className="text-[10px] text-stone-500 font-mono flex justify-between">
        <span>{tier}</span>
        <span>P(x) = {score.toFixed(3)}</span>
      </div>
    </div>
  );
};
