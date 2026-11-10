import React from "react";
import { clsx } from "clsx";

export interface GlisseCardProps extends React.HTMLAttributes<HTMLDivElement> {
  variant?: "regular" | "primary" | "solid" | "elevated";
  specular?: boolean;
  lensLift?: boolean;
}

/**
 * GlisseCard — Liquid Glass Container Surface
 * Inspired by 0kzh/glisse (https://github.com/0kzh/glisse)
 *
 * Provides a refractive, layered glassmorphism container with
 * specular glare, subtle chromatic borders, and soft depth shadows.
 */
export const GlisseCard: React.FC<GlisseCardProps> = ({
  children,
  className,
  variant = "regular",
  specular = true,
  lensLift = false,
  ...props
}) => {
  const variantStyles = {
    regular: "bg-[#111a1c]/75 border-[#26383a]/80 shadow-[0_8px_32px_rgba(0,0,0,0.37)]",
    primary: "bg-[#172628]/80 border-[#324f4d]/80 shadow-[0_12px_40px_rgba(0,0,0,0.45)]",
    solid: "bg-[#0d1416]/90 border-[#1e2a2c] shadow-[0_4px_20px_rgba(0,0,0,0.5)]",
    elevated: "bg-[#1c2e30]/85 border-[#426b68]/80 shadow-[0_16px_48px_rgba(0,0,0,0.55)]",
  };

  return (
    <div
      className={clsx(
        "relative rounded-xl border backdrop-blur-md backdrop-saturate-150 transition-all duration-200",
        variantStyles[variant],
        lensLift && "hover:-translate-y-0.5 hover:shadow-[0_16px_40px_rgba(0,0,0,0.5)] hover:border-[#70c9c1]/50",
        className
      )}
      {...props}
    >
      {/* 0kzh/glisse Specular Reflection Hairline */}
      {specular && (
        <div
          className="pointer-events-none absolute inset-x-0 top-0 h-[1px] rounded-t-xl bg-gradient-to-r from-transparent via-white/20 to-transparent"
          aria-hidden="true"
        />
      )}
      {children}
    </div>
  );
};
