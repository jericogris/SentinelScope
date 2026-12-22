'use client';

import React, { createContext, useContext, useEffect, useState, useMemo } from 'react';

export type ThemeId =
  | 'original'
  | 'midnight-security'
  | 'arctic-light'
  | 'cyber-neon'
  | 'graphite-pro'
  | 'ocean-blue'
  | 'emerald-operations'
  | 'royal-violet'
  | 'warm-sand'
  | 'high-contrast';

export interface ThemeDefinition {
  id: ThemeId;
  name: string;
  description: string;
  isLight?: boolean;
  swatches: {
    bg: string;
    card: string;
    accent: string;
    secondaryAccent: string;
    text: string;
    border: string;
    previewBg: string;
    previewBorder: string;
    badgeBg: string;
    badgeText: string;
    badgeBorder: string;
    btnBg: string;
    btnText: string;
  };
}

export const THEMES: ThemeDefinition[] = [
  {
    id: 'original',
    name: 'SentinelScope Original',
    description: 'Deep obsidian and cyber-sleek default security operations dashboard.',
    isLight: false,
    swatches: {
      bg: '#0a101f',
      card: '#10192e',
      accent: '#38bdf8',
      secondaryAccent: '#3b82f6',
      text: '#ffffff',
      border: 'rgba(56, 189, 248, 0.6)',
      previewBg: '#172442',
      previewBorder: '#38bdf8',
      badgeBg: 'rgba(16, 185, 129, 0.3)',
      badgeText: '#34d399',
      badgeBorder: '#10b981',
      btnBg: 'linear-gradient(135deg, #0284c7 0%, #38bdf8 100%)',
      btnText: '#ffffff',
    },
  },
  {
    id: 'midnight-security',
    name: 'Midnight Security',
    description: 'Deep navy backgrounds, dark slate panels, and subtle blue cybersecurity accents.',
    isLight: false,
    swatches: {
      bg: '#0a142c',
      card: '#101d3d',
      accent: '#3b82f6',
      secondaryAccent: '#1d4ed8',
      text: '#ffffff',
      border: 'rgba(59, 130, 246, 0.7)',
      previewBg: '#182b54',
      previewBorder: '#3b82f6',
      badgeBg: 'rgba(59, 130, 246, 0.35)',
      badgeText: '#93c5fd',
      badgeBorder: '#60a5fa',
      btnBg: 'linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%)',
      btnText: '#ffffff',
    },
  },
  {
    id: 'arctic-light',
    name: 'Arctic Light',
    description: 'Clean white surfaces, soft gray panels, dark readable text, and cool enterprise blue.',
    isLight: true,
    swatches: {
      bg: '#f8fafc',
      card: '#ffffff',
      accent: '#0284c7',
      secondaryAccent: '#2563eb',
      text: '#0f172a',
      border: '#94a3b8',
      previewBg: '#e2e8f0',
      previewBorder: '#64748b',
      badgeBg: '#dcfce7',
      badgeText: '#15803d',
      badgeBorder: '#16a34a',
      btnBg: '#0284c7',
      btnText: '#ffffff',
    },
  },
  {
    id: 'cyber-neon',
    name: 'Cyber Neon',
    description: 'Near-black backgrounds with high-contrast electric green and neon cyan vectors.',
    isLight: false,
    swatches: {
      bg: '#020408',
      card: '#040d1a',
      accent: '#00f0ff',
      secondaryAccent: '#00ff9d',
      text: '#f0fdf4',
      border: 'rgba(0, 240, 255, 0.45)',
      previewBg: '#071626',
      previewBorder: '#00f0ff',
      badgeBg: 'rgba(0, 255, 157, 0.25)',
      badgeText: '#00ff9d',
      badgeBorder: '#00ff9d',
      btnBg: '#00f0ff',
      btnText: '#020408',
    },
  },
  {
    id: 'graphite-pro',
    name: 'Graphite Pro',
    description: 'Charcoal surfaces, neutral gray panels, silver borders, and executive blue highlights.',
    isLight: false,
    swatches: {
      bg: '#121316',
      card: '#1e2027',
      accent: '#60a5fa',
      secondaryAccent: '#3b82f6',
      text: '#f9fafb',
      border: 'rgba(255, 255, 255, 0.3)',
      previewBg: '#222630',
      previewBorder: '#60a5fa',
      badgeBg: 'rgba(96, 165, 250, 0.3)',
      badgeText: '#bfdbfe',
      badgeBorder: '#60a5fa',
      btnBg: '#3b82f6',
      btnText: '#ffffff',
    },
  },
  {
    id: 'ocean-blue',
    name: 'Ocean Blue',
    description: 'Deep ocean maritime backgrounds, blue-gray surfaces, teal accents, and soft cyan.',
    isLight: false,
    swatches: {
      bg: '#071322',
      card: '#0f223d',
      accent: '#14b8a6',
      secondaryAccent: '#38bdf8',
      text: '#f0fdfa',
      border: 'rgba(20, 184, 166, 0.45)',
      previewBg: '#112844',
      previewBorder: '#14b8a6',
      badgeBg: 'rgba(20, 184, 166, 0.3)',
      badgeText: '#5eead4',
      badgeBorder: '#14b8a6',
      btnBg: '#14b8a6',
      btnText: '#071322',
    },
  },
  {
    id: 'emerald-operations',
    name: 'Emerald Operations',
    description: 'Deep forest green surfaces with vivid emerald indicators for security operations centers.',
    isLight: false,
    swatches: {
      bg: '#05130e',
      card: '#0c261d',
      accent: '#10b981',
      secondaryAccent: '#34d399',
      text: '#f0fdf4',
      border: 'rgba(16, 185, 129, 0.45)',
      previewBg: '#0e2b1f',
      previewBorder: '#10b981',
      badgeBg: 'rgba(16, 185, 129, 0.3)',
      badgeText: '#6ee7b7',
      badgeBorder: '#10b981',
      btnBg: '#10b981',
      btnText: '#05130e',
    },
  },
  {
    id: 'royal-violet',
    name: 'Royal Violet',
    description: 'Deep royal purple backgrounds, refined lavender panels, and elegant purple accents.',
    isLight: false,
    swatches: {
      bg: '#0d0a1a',
      card: '#1c1438',
      accent: '#a855f7',
      secondaryAccent: '#c084fc',
      text: '#faf5ff',
      border: 'rgba(168, 85, 247, 0.45)',
      previewBg: '#241944',
      previewBorder: '#a855f7',
      badgeBg: 'rgba(168, 85, 247, 0.3)',
      badgeText: '#e9d5ff',
      badgeBorder: '#c084fc',
      btnBg: '#a855f7',
      btnText: '#ffffff',
    },
  },
  {
    id: 'warm-sand',
    name: 'Warm Sand',
    description: 'Warm off-white sand surfaces, muted brown-gray typography, and amber accents.',
    isLight: true,
    swatches: {
      bg: '#f5f2eb',
      card: '#ffffff',
      accent: '#d97706',
      secondaryAccent: '#b45309',
      text: '#1c1917',
      border: '#d4ccbe',
      previewBg: '#ede6d8',
      previewBorder: '#b8ad9c',
      badgeBg: '#fef3c7',
      badgeText: '#92400e',
      badgeBorder: '#d97706',
      btnBg: '#d97706',
      btnText: '#ffffff',
    },
  },
  {
    id: 'high-contrast',
    name: 'High Contrast',
    description: 'Maximum contrast pure black surfaces with solid white borders and high-visibility controls.',
    isLight: false,
    swatches: {
      bg: '#000000',
      card: '#0a0a0a',
      accent: '#ffff00',
      secondaryAccent: '#00ffff',
      text: '#ffffff',
      border: '#ffffff',
      previewBg: '#141414',
      previewBorder: '#ffffff',
      badgeBg: '#ffffff',
      badgeText: '#000000',
      badgeBorder: '#ffffff',
      btnBg: '#ffff00',
      btnText: '#000000',
    },
  },
];

const STORAGE_KEY = 'sentinelscope_theme';

interface ThemeContextType {
  theme: ThemeId;
  themeDef: ThemeDefinition;
  setTheme: (id: ThemeId) => void;
  resetTheme: () => void;
  availableThemes: ThemeDefinition[];
}

const ThemeContext = createContext<ThemeContextType | undefined>(undefined);

export const ThemeProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [theme, setThemeState] = useState<ThemeId>('original');
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
    try {
      const stored = localStorage.getItem(STORAGE_KEY) as ThemeId | null;
      if (stored && THEMES.some((t) => t.id === stored)) {
        setThemeState(stored);
        document.documentElement.setAttribute('data-theme', stored);
      } else {
        setThemeState('original');
        document.documentElement.setAttribute('data-theme', 'original');
      }
    } catch {
      // Fallback in case of localStorage disabled/blocked
      setThemeState('original');
      document.documentElement.setAttribute('data-theme', 'original');
    }
  }, []);

  const setTheme = React.useCallback((id: ThemeId) => {
    if (!THEMES.some((t) => t.id === id)) return;
    setThemeState(id);
    try {
      localStorage.setItem(STORAGE_KEY, id);
    } catch {}
    document.documentElement.setAttribute('data-theme', id);
  }, []);

  const resetTheme = React.useCallback(() => {
    setTheme('original');
  }, [setTheme]);

  const currentThemeDef = useMemo(() => {
    return THEMES.find((t) => t.id === theme) || THEMES[0];
  }, [theme]);

  const value = useMemo(
    () => ({
      theme,
      themeDef: currentThemeDef,
      setTheme,
      resetTheme,
      availableThemes: THEMES,
    }),
    [theme, currentThemeDef, setTheme, resetTheme]
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
};

export const useTheme = (): ThemeContextType => {
  const context = useContext(ThemeContext);
  if (!context) {
    throw new Error('useTheme must be used within a ThemeProvider');
  }
  return context;
};
