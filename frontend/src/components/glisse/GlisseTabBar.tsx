import React, { useRef, useEffect, useState } from "react";
import { clsx } from "clsx";

export interface TabItem {
  value: string;
  label: string;
  icon?: React.ReactNode;
  badge?: string | number;
}

export interface GlisseTabBarProps {
  items: TabItem[];
  value: string;
  onValueChange: (value: string) => void;
  className?: string;
  "aria-label"?: string;
}

/**
 * GlisseTabBar — Liquid Glass Navigation Tab Bar
 * Inspired by 0kzh/glisse (https://github.com/0kzh/glisse)
 *
 * Implements Apple's macOS/iOS floating liquid glass tab bar
 * with a smoothly sliding translucent pill indicator.
 */
export const GlisseTabBar: React.FC<GlisseTabBarProps> = ({
  items,
  value,
  onValueChange,
  className,
  "aria-label": ariaLabel = "Navigation",
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [indicatorStyle, setIndicatorStyle] = useState<{ left: number; width: number }>({
    left: 4,
    width: 0,
  });

  useEffect(() => {
    if (!containerRef.current) return;
    const activeEl = containerRef.current.querySelector(
      `[data-tab-value="${value}"]`
    ) as HTMLElement | null;

    if (activeEl) {
      setIndicatorStyle({
        left: activeEl.offsetLeft,
        width: activeEl.offsetWidth,
      });
    }
  }, [value, items]);

  return (
    <div
      ref={containerRef}
      role="tablist"
      aria-label={ariaLabel}
      className={clsx(
        "relative inline-flex items-center gap-1 rounded-xl border border-[#2a3c3e]/80 bg-[#0d1618]/80 p-1 backdrop-blur-md shadow-[0_8px_30px_rgba(0,0,0,0.4)]",
        className
      )}
    >
      {/* Sliding Liquid Glass Capsule Pill Indicator */}
      {indicatorStyle.width > 0 && (
        <div
          className="absolute top-1 bottom-1 rounded-lg bg-gradient-to-b from-[#1e3639]/90 to-[#142628]/95 border border-[#70c9c1]/50 shadow-[0_2px_8px_rgba(0,0,0,0.3)] transition-all duration-200 ease-out"
          style={{
            left: `${indicatorStyle.left}px`,
            width: `${indicatorStyle.width}px`,
          }}
          aria-hidden="true"
        >
          {/* Top specular reflection */}
          <div className="absolute inset-x-2 top-0 h-[1px] bg-gradient-to-r from-transparent via-white/30 to-transparent" />
        </div>
      )}

      {items.map((tab) => {
        const isSelected = tab.value === value;
        return (
          <button
            key={tab.value}
            role="tab"
            aria-selected={isSelected}
            data-tab-value={tab.value}
            onClick={() => onValueChange(tab.value)}
            className={clsx(
              "relative z-10 inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-medium transition-colors duration-150",
              isSelected
                ? "text-white font-semibold"
                : "text-[#8a9e9b] hover:text-[#e4e7df]"
            )}
          >
            {tab.icon && <span className="shrink-0">{tab.icon}</span>}
            <span>{tab.label}</span>
            {tab.badge !== undefined && (
              <span
                className={clsx(
                  "rounded-full px-1.5 py-0.2 text-[9px] font-mono",
                  isSelected
                    ? "bg-[#70c9c1]/20 text-[#70c9c1]"
                    : "bg-white/10 text-[#8a9e9b]"
                )}
              >
                {tab.badge}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
};
