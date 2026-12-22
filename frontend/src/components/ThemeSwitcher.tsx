'use client';

import React, { useState, useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import { useTheme, THEMES, ThemeId, ThemeDefinition } from '@/lib/theme';

interface ThemePreviewCardProps {
  themeDef: ThemeDefinition;
  isActive: boolean;
  onSelect: (id: ThemeId) => void;
}

export const ThemePreviewCard: React.FC<ThemePreviewCardProps> = ({
  themeDef,
  isActive,
  onSelect,
}) => {
  const { swatches, name, description } = themeDef;

  return (
    <div
      onClick={() => onSelect(themeDef.id)}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onSelect(themeDef.id);
        }
      }}
      role="button"
      tabIndex={0}
      aria-label={`Select ${name} theme`}
      aria-pressed={isActive}
      style={{
        background: swatches.card,
        border: isActive ? `2.5px solid ${swatches.accent}` : `1.5px solid ${swatches.border}`,
        borderRadius: '12px',
        padding: '18px',
        cursor: 'pointer',
        transition: 'all 0.2s ease',
        boxShadow: isActive
          ? `0 0 0 3px ${swatches.accent}, 0 10px 28px rgba(0, 0, 0, 0.5)`
          : '0 4px 18px rgba(0, 0, 0, 0.3)',
        display: 'flex',
        flexDirection: 'column',
        gap: '14px',
        outline: 'none',
        position: 'relative',
        overflow: 'hidden',
      }}
      className="theme-card-option"
    >
      {/* Top Header with Name and Active Pill */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', minWidth: 0 }}>
          <span
            style={{
              width: '14px',
              height: '14px',
              borderRadius: '50%',
              backgroundColor: swatches.accent,
              boxShadow: `0 0 10px ${swatches.accent}`,
              flexShrink: 0,
            }}
          />
          <h4
            style={{
              fontSize: '15px',
              fontWeight: 800,
              color: swatches.text,
              margin: 0,
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              letterSpacing: '-0.2px',
            }}
          >
            {name}
          </h4>
        </div>

        {isActive && (
          <span
            style={{
              fontSize: '10.5px',
              fontWeight: 800,
              textTransform: 'uppercase',
              letterSpacing: '0.8px',
              padding: '3px 9px',
              borderRadius: '999px',
              backgroundColor: swatches.accent,
              color: swatches.bg === '#ffffff' || swatches.bg === '#f8fafc' || swatches.bg === '#f5f2eb' ? '#ffffff' : '#070a12',
            }}
          >
            Active
          </span>
        )}
      </div>

      <p
        style={{
          fontSize: '11px',
          color: themeDef.isLight ? '#475569' : '#94a3b8',
          margin: 0,
          lineHeight: '1.4',
          minHeight: '30px',
        }}
      >
        {description}
      </p>

      {/* Color Swatches Palette */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
        <span
          title="Background"
          style={{
            width: '18px',
            height: '18px',
            borderRadius: '4px',
            backgroundColor: swatches.bg,
            border: `1px solid ${swatches.border}`,
          }}
        />
        <span
          title="Card Surface"
          style={{
            width: '18px',
            height: '18px',
            borderRadius: '4px',
            backgroundColor: swatches.card,
            border: `1px solid ${swatches.border}`,
          }}
        />
        <span
          title="Primary Accent"
          style={{
            width: '18px',
            height: '18px',
            borderRadius: '4px',
            backgroundColor: swatches.accent,
            border: `1px solid ${swatches.border}`,
          }}
        />
        <span
          title="Secondary Accent"
          style={{
            width: '18px',
            height: '18px',
            borderRadius: '4px',
            backgroundColor: swatches.secondaryAccent,
            border: `1px solid ${swatches.border}`,
          }}
        />
        <span
          title="Text Contrast"
          style={{
            width: '18px',
            height: '18px',
            borderRadius: '4px',
            backgroundColor: swatches.text,
            border: `1px solid ${swatches.border}`,
          }}
        />
      </div>

      {/* Mini Mockup Preview Box */}
      <div
        style={{
          backgroundColor: swatches.previewBg,
          border: `2.5px solid ${swatches.previewBorder}`,
          borderRadius: '12px',
          padding: '16px 18px',
          display: 'flex',
          flexDirection: 'column',
          gap: '12px',
          boxShadow: themeDef.isLight
            ? '0 6px 18px rgba(0, 0, 0, 0.1)'
            : '0 8px 24px rgba(0, 0, 0, 0.5), inset 0 1px 0 rgba(255, 255, 255, 0.1)',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
          <span
            style={{
              fontSize: '14px',
              fontWeight: 800,
              color: swatches.text,
              letterSpacing: '0.2px',
              lineHeight: 1.2,
            }}
          >
            Security Scope
          </span>
          {/* Sample Status Badge */}
          <span
            style={{
              fontSize: '11.5px',
              fontWeight: 800,
              letterSpacing: '0.8px',
              padding: '4px 11px',
              borderRadius: '999px',
              backgroundColor: swatches.badgeBg,
              color: swatches.badgeText,
              border: `1.5px solid ${swatches.badgeBorder}`,
              display: 'inline-flex',
              alignItems: 'center',
              lineHeight: 1.2,
              boxShadow: '0 1px 4px rgba(0, 0, 0, 0.2)',
            }}
          >
            CONFIRMED
          </span>
        </div>

        {/* Sample Action Button */}
        <div
          style={{
            fontSize: '13.5px',
            fontWeight: 800,
            letterSpacing: '0.3px',
            padding: '10px 16px',
            borderRadius: '8px',
            background: swatches.btnBg,
            color: swatches.btnText,
            textAlign: 'center',
            boxShadow: `0 3px 14px ${swatches.accent}60`,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            userSelect: 'none',
          }}
        >
          Audit Target
        </div>
      </div>
    </div>
  );
};

export interface ThemeCustomizerPanelProps {
  onThemeSelected?: () => void;
}

export const ThemeCustomizerPanel: React.FC<ThemeCustomizerPanelProps> = ({ onThemeSelected }) => {
  const { theme, setTheme, resetTheme, availableThemes } = useTheme();

  const handleSelect = (id: ThemeId) => {
    setTheme(id);
    if (onThemeSelected) {
      onThemeSelected();
    }
  };

  const handleReset = () => {
    resetTheme();
    if (onThemeSelected) {
      onThemeSelected();
    }
  };

  return (
    <div>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          marginBottom: '20px',
          flexWrap: 'wrap',
          gap: '12px',
        }}
      >
        <div>
          <div style={{ fontSize: '14px', fontWeight: 700, color: 'var(--text-primary)' }}>
            10 Curated Platform Colorways
          </div>
          <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '2px' }}>
            Switch visual aesthetics instantly. Content, telemetry, findings, and assessment metrics remain completely preserved.
          </div>
        </div>

        <button
          onClick={handleReset}
          className="btn btn-secondary btn-sm"
          style={{ fontSize: '12px' }}
          title="Restore SentinelScope Original theme"
        >
          ↺ Reset to Default
        </button>
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))',
          gap: '16px',
        }}
      >
        {availableThemes.map((t) => (
          <ThemePreviewCard
            key={t.id}
            themeDef={t}
            isActive={theme === t.id}
            onSelect={handleSelect}
          />
        ))}
      </div>
    </div>
  );
};

export const ThemeSwitcherModal: React.FC<{ isOpen: boolean; onClose: () => void }> = ({
  isOpen,
  onClose,
}) => {
  const modalRef = useRef<HTMLDivElement>(null);
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isOpen) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  // Ensure modal always starts at the top so the first themes are fully visible and scrollable
  useEffect(() => {
    if (isOpen && modalRef.current) {
      modalRef.current.scrollTop = 0;
    }
  }, [isOpen]);

  if (!isOpen || !mounted) return null;

  return createPortal(
    <div
      className="modal-overlay"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Theme Customization System"
      style={{ zIndex: 9999 }}
    >
      <div
        ref={modalRef}
        className="modal-content"
        onClick={(e) => e.stopPropagation()}
        style={{
          maxWidth: '960px',
          width: '100%',
          maxHeight: 'calc(100vh - 64px)',
          overflowY: 'auto',
          WebkitOverflowScrolling: 'touch',
        }}
      >
        <div
          className="panel-header"
          style={{
            position: 'sticky',
            top: '-28px',
            margin: '-28px -28px 20px -28px',
            padding: '20px 28px',
            background: 'var(--bg-modal)',
            borderBottom: '1px solid var(--border-card)',
            zIndex: 30,
            backdropFilter: 'blur(16px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <span style={{ fontSize: '20px' }}>🎨</span>
            <div>
              <h3 className="panel-title" style={{ margin: 0 }}>
                Theme Customization Engine
              </h3>
              <p style={{ fontSize: '11.5px', color: 'var(--text-muted)', margin: '2px 0 0 0' }}>
                Select from 10 high-performance security dashboard themes. Instant client-side switching.
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            style={{
              background: 'rgba(255, 255, 255, 0.08)',
              border: '1px solid var(--border-card)',
              color: 'var(--text-primary)',
              width: '34px',
              height: '34px',
              borderRadius: '8px',
              fontSize: '18px',
              fontWeight: 700,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              cursor: 'pointer',
              transition: 'all 0.2s ease',
              lineHeight: 1,
              flexShrink: 0,
            }}
            aria-label="Close"
            title="Close"
            className="modal-close-x-btn"
          >
            ✕
          </button>
        </div>

        <ThemeCustomizerPanel onThemeSelected={onClose} />
      </div>
    </div>,
    document.body
  );
};

export const ThemeNavButton: React.FC = () => {
  const [modalOpen, setModalOpen] = useState(false);
  const { themeDef } = useTheme();

  return (
    <>
      <button
        onClick={() => setModalOpen(true)}
        className="btn btn-secondary btn-sm"
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: '8px',
          padding: '6px 12px',
          fontSize: '12px',
        }}
        aria-label="Customize Visual Theme"
        title={`Current Theme: ${themeDef.name}. Click to change.`}
      >
        <span style={{ fontSize: '14px' }}>🎨</span>
        <span
          style={{
            maxWidth: '120px',
            whiteSpace: 'nowrap',
            overflow: 'hidden',
            textOverflow: 'ellipsis',
          }}
        >
          {themeDef.name.replace('SentinelScope ', '')}
        </span>
        <span
          style={{
            width: '8px',
            height: '8px',
            borderRadius: '50%',
            backgroundColor: themeDef.swatches.accent,
            boxShadow: `0 0 6px ${themeDef.swatches.accent}`,
            display: 'inline-block',
          }}
        />
      </button>

      <ThemeSwitcherModal isOpen={modalOpen} onClose={() => setModalOpen(false)} />
    </>
  );
};
