import React, { useRef, useEffect, useState } from "react";
import { clsx } from "clsx";

export interface SegmentItem {
  value: string;
  label: string;
}

export interface GlisseSegmentedControlProps {
  items: SegmentItem[];
  value: string;
  onValueChange: (value: string) => void;
  className?: string;
  "aria-label"?: string;
}

/**
 * GlisseSegmentedControl — Liquid Glass Segmented Control
 * Inspired by 0kzh/glisse (https://github.com/0kzh/glisse)
 */
export const GlisseSegmentedControl: React.FC<GlisseSegmentedControlProps> = ({
  items,
  value,
  onValueChange,
  className,
  "aria-label": ariaLabel = "Segmented Control",
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [indicatorStyle, setIndicatorStyle] = useState<{ left: number; width: number }>({
    left: 2,
    width: 0,
  });

  useEffect(() => {
    if (!containerRef.current) return;
    const activeEl = containerRef.current.querySelector(
      `[data-segment-value="${value}"]`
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
      role="radiogroup"
      aria-label={ariaLabel}
      className={clsx(
        "relative inline-flex items-center gap-0.5 rounded-lg border border-[#243638] bg-[#0c1214]/85 p-0.5 backdrop-blur-md",
        className
      )}
    >
      {/* Sliding Pill Indicator */}
      {indicatorStyle.width > 0 && (
        <div
          className="absolute top-0.5 bottom-0.5 rounded-md bg-[#192b2d] border border-[#3b5e5b] shadow-sm transition-all duration-200 ease-out"
          style={{
            left: `${indicatorStyle.left}px`,
            width: `${indicatorStyle.width}px`,
          }}
          aria-hidden="true"
        >
          <div className="absolute inset-x-1 top-0 h-[1px] bg-gradient-to-r from-transparent via-white/25 to-transparent" />
        </div>
      )}

      {items.map((item) => {
        const isSelected = item.value === value;
        return (
          <button
            key={item.value}
            role="radio"
            aria-checked={isSelected}
            data-segment-value={item.value}
            onClick={() => onValueChange(item.value)}
            className={clsx(
              "relative z-10 px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors duration-150",
              isSelected
                ? "text-white font-semibold"
                : "text-[#7f9491] hover:text-[#e4e7df]"
            )}
          >
            {item.label}
          </button>
        );
      })}
    </div>
  );
};
