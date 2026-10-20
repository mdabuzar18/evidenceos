import React from 'react';
import {
  CheckCircle2,
  HelpCircle,
  AlertOctagon,
  Eye,
  Cpu,
  Sparkles,
  FileQuestion,
} from 'lucide-react';

export type StatusKind =
  | 'observed'
  | 'model_predicted'
  | 'ai_interpreted'
  | 'verified'
  | 'unverified'
  | 'contradicted'
  | 'insufficient_evidence';

interface VerificationStatusProps {
  status: StatusKind | string;
  size?: 'sm' | 'md';
  className?: string;
}

export const VerificationStatus: React.FC<VerificationStatusProps> = ({
  status,
  size = 'md',
  className = '',
}) => {
  const norm = (status || '').toLowerCase().replace(/\s+/g, '_');

  const configs: Record<
    string,
    { label: string; icon: React.ElementType; bg: string; text: string; border: string }
  > = {
    observed: {
      label: 'Observed Fact',
      icon: Eye,
      bg: 'bg-slate-100',
      text: 'text-slate-800',
      border: 'border-slate-300',
    },
    model_predicted: {
      label: 'Model Prediction',
      icon: Cpu,
      bg: 'bg-blue-50',
      text: 'text-blue-900',
      border: 'border-blue-200',
    },
    ai_interpreted: {
      label: 'AI Interpretation',
      icon: Sparkles,
      bg: 'bg-amber-50',
      text: 'text-amber-900',
      border: 'border-amber-200',
    },
    verified: {
      label: 'Verified Finding',
      icon: CheckCircle2,
      bg: 'bg-olive-50',
      text: 'text-olive-900',
      border: 'border-olive-200',
    },
    unverified: {
      label: 'Unverified Hypothesis',
      icon: HelpCircle,
      bg: 'bg-stone-100',
      text: 'text-stone-700',
      border: 'border-stone-300',
    },
    contradicted: {
      label: 'Contradicted / Disputed',
      icon: AlertOctagon,
      bg: 'bg-vermilion-50',
      text: 'text-vermilion-800',
      border: 'border-vermilion-200',
    },
    insufficient_evidence: {
      label: 'Insufficient Evidence',
      icon: FileQuestion,
      bg: 'bg-amber-50',
      text: 'text-amber-800',
      border: 'border-amber-300',
    },
  };

  const current = configs[norm] || configs.unverified;
  const Icon = current.icon;
  const iconSize = size === 'sm' ? 'w-3 h-3' : 'w-3.5 h-3.5';
  const textPad = size === 'sm' ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-0.5 text-xs';

  return (
    <span
      className={`inline-flex items-center space-x-1.5 font-medium rounded border ${current.bg} ${current.text} ${current.border} ${textPad} ${className}`}
      title={current.label}
    >
      <Icon className={`${iconSize} shrink-0`} aria-hidden="true" />
      <span className="tracking-tight">{current.label}</span>
    </span>
  );
};
