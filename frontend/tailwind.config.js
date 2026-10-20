/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: "#090d16",
          card: "#0f172a",
          surface: "#172033",
          border: "#1e293b",
          borderHighlight: "#334155",
          accentTeal: "#14b8a6",
          accentBlue: "#3b82f6",
          textPrimary: "#f8fafc",
          textSecondary: "#94a3b8",
          textMuted: "#64748b",
          critical: "#ef4444",
          high: "#f97316",
          medium: "#eab308",
          low: "#3b82f6",
          benign: "#10b981",
        }
      }
    },
  },
  plugins: [],
}
