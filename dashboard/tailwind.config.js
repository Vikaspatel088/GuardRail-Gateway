/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Inter"', '"Segoe UI"', '-apple-system', 'BlinkMacSystemFont', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', '"Cascadia Code"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
      colors: {
        canvas: 'rgb(var(--bg-canvas-rgb) / <alpha-value>)',
        surface: 'rgb(var(--bg-surface-rgb) / <alpha-value>)',
        elevated: 'rgb(var(--bg-elevated-rgb) / <alpha-value>)',
        sunken: 'rgb(var(--bg-sunken-rgb) / <alpha-value>)',
        ink: 'rgb(var(--text-primary-rgb) / <alpha-value>)',
        secondary: 'rgb(var(--text-secondary-rgb) / <alpha-value>)',
        muted: 'rgb(var(--text-muted-rgb) / <alpha-value>)',
        hairline: 'rgb(var(--border-subtle-rgb) / <alpha-value>)',
        'hairline-strong': 'rgb(var(--border-strong-rgb) / <alpha-value>)',
        sage: 'rgb(var(--accent-sage-rgb) / <alpha-value>)',
        'sage-ink': 'rgb(var(--accent-sage-ink-rgb) / <alpha-value>)',
        copper: 'rgb(var(--accent-copper-rgb) / <alpha-value>)',
        danger: 'rgb(var(--accent-danger-rgb) / <alpha-value>)',
        amber: {
          300: 'rgb(var(--accent-amber-rgb) / <alpha-value>)',
          400: 'rgb(var(--accent-amber-rgb) / <alpha-value>)',
          500: 'rgb(var(--accent-amber-rgb) / <alpha-value>)',
        },
      },
    },
  },
  plugins: [],
};
