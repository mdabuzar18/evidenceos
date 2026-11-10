import React from "react";
import { clsx } from "clsx";

export interface GlisseButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "glass" | "filled" | "tinted" | "destructive";
  size?: "sm" | "md" | "lg";
  icon?: React.ReactNode;
}

/**
 * GlisseButton — Liquid Glass Button
 * Inspired by 0kzh/glisse (https://github.com/0kzh/glisse)
 *
 * Implements Apple-inspired interactive glass physics with specular highlight,
 * refractive border glow, and smooth tactile press feedback.
 */
export const GlisseButton: React.FC<GlisseButtonProps> = ({
  children,
  className,
  variant = "glass",
  size = "md",
  icon,
  disabled,
  ...props
}) => {
  const sizeStyles = {
    sm: "px-2.5 py-1 text-xs gap-1.5 rounded-lg",
    md: "px-3.5 py-1.5 text-xs font-medium gap-2 rounded-lg",
    lg: "px-4.5 py-2 text-sm font-semibold gap-2.5 rounded-xl",
  };

  const variantStyles = {
    glass:
      "bg-[#142224]/70 hover:bg-[#1a2d30]/85 text-[#e4e7df] border border-[#344d4b]/70 hover:border-[#70c9c1]/60 shadow-[0_4px_16px_rgba(0,0,0,0.35)] hover:shadow-[0_6px_20px_rgba(0,0,0,0.45)]",
    filled:
      "bg-[#285b60] hover:bg-[#326a6d] text-white border border-[#3c7375] shadow-[0_4px_14px_rgba(40,91,96,0.35)]",
    tinted:
      "bg-[#1e3c3f]/50 hover:bg-[#25494d]/70 text-[#70c9c1] border border-[#2e5755]/70 hover:border-[#70c9c1]/50",
    destructive:
      "bg-[#451818]/70 hover:bg-[#5a1f1f]/85 text-[#fca5a5] border border-[#6b2525]/70 hover:border-[#ef4444]/60",
  };

  return (
    <button
      className={clsx(
        "relative inline-flex items-center justify-center font-medium backdrop-blur-md transition-all duration-150 active:scale-[0.98]",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#70c9c1]/50",
        sizeStyles[size],
        variantStyles[variant],
        disabled && "opacity-40 cursor-not-allowed pointer-events-none",
        className
      )}
      disabled={disabled}
      {...props}
    >
      {/* Specular glare edge */}
      <span
        className="pointer-events-none absolute inset-x-0 top-0 h-[1px] rounded-t-lg bg-gradient-to-r from-transparent via-white/25 to-transparent"
        aria-hidden="true"
      />
      {icon && <span className="inline-flex shrink-0">{icon}</span>}
      {children && <span>{children}</span>}
    </button>
  );
};
