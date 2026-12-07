import type { ReactNode } from 'react';
import type { Severity } from '../api/types';

export const SEV_COLORS: Record<string, string> = {
  CRITICAL: '#FF2D55',
  HIGH: '#FF8A00',
  MEDIUM: '#FFD60A',
  LOW: '#34D399',
  INFO: '#60A5FA',
};

export function SevBadge({ sev }: { sev: string }) {
  return <span className={`sev ${sev}`}>{sev}</span>;
}

export function Glass({
  children,
  glow,
  className = '',
  style,
  onClick,
}: {
  children: ReactNode;
  glow?: boolean;
  className?: string;
  style?: React.CSSProperties;
  onClick?: () => void;
}) {
  return (
    <div
      className={`glass ${glow ? 'glow' : ''} ${className}`}
      style={style}
      onClick={onClick}
    >
      {children}
    </div>
  );
}

export function fmtTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toISOString().slice(11, 19);
}

export function fmtDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return `${d.toISOString().slice(0, 10)} ${d.toISOString().slice(11, 19)} UTC`;
}

export function initials(name: string): string {
  return name
    .split(/[\s@._-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase())
    .join('');
}

export function isCritical(sev: Severity | string): boolean {
  return sev === 'CRITICAL';
}
