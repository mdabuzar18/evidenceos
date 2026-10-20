import React from 'react';

interface StatusPillProps {
  status: string;
  variant?: 'healthy' | 'warning' | 'error' | 'neutral';
}

export const StatusPill: React.FC<StatusPillProps> = ({ status, variant = 'neutral' }) => {
  const variantStyles = {
    healthy: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
    warning: 'bg-amber-500/10 text-amber-400 border-amber-500/30',
    error: 'bg-red-500/10 text-red-400 border-red-500/30',
    neutral: 'bg-slate-500/10 text-slate-300 border-slate-500/30',
  };

  const dotStyles = {
    healthy: 'bg-emerald-400',
    warning: 'bg-amber-400',
    error: 'bg-red-400',
    neutral: 'bg-slate-400',
  };

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${variantStyles[variant]}`}>
      <span className={`w-1.5 h-1.5 rounded-full mr-1.5 ${dotStyles[variant]}`} />
      {status}
    </span>
  );
};
