// Button, StatusChip, Notice, and the async state family (DESIGN_SYSTEM.md
// §5.3/§5.4). Status is never communicated by color alone: every chip and
// notice carries a text label, and icons are decorative (aria-hidden).

import type { ReactNode } from 'react';

export type ButtonVariant = 'primary' | 'secondary' | 'danger' | 'quiet';

export function Button({
  children,
  onClick,
  variant = 'secondary',
  disabled,
  type = 'button',
}: {
  children: ReactNode;
  onClick?: () => void;
  variant?: ButtonVariant;
  disabled?: boolean;
  type?: 'button' | 'submit';
}) {
  return (
    <button
      type={type}
      className={`button button-${variant}`}
      onClick={onClick}
      disabled={disabled}
    >
      {children}
    </button>
  );
}

export type ChipTone = 'protected' | 'waiting' | 'danger' | 'info' | 'offline';

export function StatusChip({
  tone,
  icon,
  children,
}: {
  tone: ChipTone;
  icon?: string;
  children: ReactNode;
}) {
  return (
    <span className={`status-chip chip-${tone}`}>
      {icon ? (
        <span className="chip-icon" aria-hidden="true">
          {icon}
        </span>
      ) : null}
      <span className="chip-label">{children}</span>
    </span>
  );
}

export interface NoticeProps {
  variant: 'info' | 'attention' | 'danger' | 'stale';
  heading: string;
  body?: string;
  actionLabel?: string;
  onAction?: () => void;
  onDismiss?: () => void;
  role?: 'status' | 'alert';
}

export function Notice({
  variant,
  heading,
  body,
  actionLabel,
  onDismiss,
  onAction,
  role = 'status',
}: NoticeProps) {
  return (
    <section className={`notice notice-${variant}`} role={role}>
      <span className="notice-icon" aria-hidden="true">
        {noticeIcon(variant)}
      </span>
      <div className="notice-content">
        <h3 className="notice-heading">{heading}</h3>
        {body ? <p className="notice-body">{body}</p> : null}
        {actionLabel && onAction ? (
          <button type="button" className="notice-action" onClick={onAction}>
            {actionLabel}
          </button>
        ) : null}
      </div>
      {onDismiss ? (
        <button type="button" className="notice-dismiss" onClick={onDismiss} aria-label="Dismiss notification">
          Dismiss
        </button>
      ) : null}
    </section>
  );
}

function noticeIcon(variant: string): string {
  switch (variant) {
    case 'attention':
      return '!';
    case 'danger':
      return '✕';
    case 'stale':
      return '◷';
    default:
      return 'i';
  }
}

export function EmptyState({
  title,
  body,
  children,
}: {
  title: string;
  body?: string;
  children?: ReactNode;
}) {
  return (
    <section className="empty-state">
      <h2>{title}</h2>
      {body ? <p>{body}</p> : null}
      {children}
    </section>
  );
}

export function LoadingState({ label = 'Loading…' }: { label?: string }) {
  return <p className="loading-state">{label}</p>;
}

export function ErrorState({ message }: { message: string }) {
  return (
    <section className="error-state" role="alert">
      <h2>Something went wrong</h2>
      <p>{message}</p>
    </section>
  );
}

export function StaleState({ children }: { children: ReactNode }) {
  return (
    <section className="stale-state">
      <StatusChip tone="offline" icon="◷">
        Last known
      </StatusChip>
      {children}
    </section>
  );
}
