import React from "react";

/**
 * GlisseFilter — SVG Refraction & Chromatic Aberration Filter
 * Inspired by 0kzh/glisse (https://github.com/0kzh/glisse)
 *
 * Implements physical glass lens optics by warping boundary light
 * via SVG displacement mapping and subtle edge color fringing.
 */
export const GlisseFilter: React.FC = () => {
  return (
    <svg
      style={{ position: "absolute", width: 0, height: 0, pointerEvents: "none" }}
      aria-hidden="true"
    >
      <defs>
        {/* Optical glass refraction filter */}
        <filter id="glisse-refraction" x="-20%" y="-20%" width="140%" height="140%">
          <feTurbulence
            type="fractalNoise"
            baseFrequency="0.015 0.015"
            numOctaves={1}
            result="noise"
          />
          <feDisplacementMap
            in="SourceGraphic"
            in2="noise"
            scale={4}
            xChannelSelector="R"
            yChannelSelector="G"
          />
        </filter>

        {/* Subtle chromatic dispersion at edges */}
        <filter id="glisse-chromatic" x="-10%" y="-10%" width="120%" height="120%">
          <feOffset in="SourceGraphic" dx="0.6" dy="0" result="redOffset" />
          <feOffset in="SourceGraphic" dx="-0.6" dy="0" result="blueOffset" />
          <feBlend in="redOffset" in2="SourceGraphic" mode="screen" result="rb" />
          <feBlend in="blueOffset" in2="rb" mode="screen" />
        </filter>
      </defs>
    </svg>
  );
};
