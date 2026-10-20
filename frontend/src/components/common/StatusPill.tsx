import React from 'react';

interface StatusPillProps {
  status: string;
  variant?: 'healthy' | 'warning' | 'error' | 'neutral';
}

export const StatusPill: React.FC<StatusPillProps> = ({ status, variant = 'neutral' }) => {
  const variantStyles = {
    healthy: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40 shadow-[0_0_12px_rgba(16,185,129,0.25)]',
    warning: 'bg-amber-500/15 text-amber-300 border-amber-500/40 shadow-[0_0_12px_rgba(245,158,11,0.25)]',
    error: 'bg-red-500/15 text-red-300 border-red-500/40 shadow-[0_0_12px_rgba(239,68,68,0.25)]',
    neutral: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
  };

  const dotStyles = {
    healthy: 'bg-emerald-400 drop-shadow-[0_0_4px_rgba(52,211,153,0.8)]',
    warning: 'bg-amber-400 drop-shadow-[0_0_4px_rgba(251,191,36,0.8)]',
    error: 'bg-red-400 drop-shadow-[0_0_4px_rgba(248,113,113,0.8)]',
    neutral: 'bg-slate-400',
  };

  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[10px] font-semibold border backdrop-blur-md uppercase tracking-wider ${variantStyles[variant]}`}>
      <span className={`w-1.5 h-1.5 rounded-full mr-1.5 ${dotStyles[variant]} animate-pulse`} />
      {status}
    </span>
  );
};
