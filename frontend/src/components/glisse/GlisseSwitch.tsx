import React from "react";
import { clsx } from "clsx";

export interface GlisseSwitchProps {
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  disabled?: boolean;
  className?: string;
  "aria-label"?: string;
}

/**
 * GlisseSwitch — Liquid Glass Toggle Switch
 * Inspired by 0kzh/glisse (https://github.com/0kzh/glisse)
 */
export const GlisseSwitch: React.FC<GlisseSwitchProps> = ({
  checked,
  onCheckedChange,
  disabled = false,
  className,
  "aria-label": ariaLabel = "Toggle",
}) => {
  return (
    <button
      role="switch"
      type="button"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={() => onCheckedChange(!checked)}
      className={clsx(
        "relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition-colors duration-200 ease-in-out focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#70c9c1]/50",
        checked
          ? "bg-[#285b60] border-[#3c7375] shadow-[0_2px_8px_rgba(40,91,96,0.4)]"
          : "bg-[#10181a] border-[#26383a]",
        disabled && "opacity-40 cursor-not-allowed",
        className
      )}
    >
      {/* Specular glare edge */}
      <span
        className="pointer-events-none absolute inset-x-0 top-0 h-[1px] rounded-t-full bg-gradient-to-r from-transparent via-white/20 to-transparent"
        aria-hidden="true"
      />
      {/* Switch Knob with Glass Reflection */}
      <span
        className={clsx(
          "pointer-events-none inline-block h-4 w-4 transform rounded-full bg-gradient-to-b from-white to-[#cbd5e1] shadow-md transition-transform duration-200 ease-in-out",
          checked ? "translate-x-4.5 bg-white" : "translate-x-0.5"
        )}
      />
    </button>
  );
};
