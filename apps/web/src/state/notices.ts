// Notice store. Alerts never auto-dismiss, but users can dismiss them after reading.

export type NoticeVariant = 'info' | 'attention' | 'danger' | 'stale';

export interface Notice {
  id: number;
  variant: NoticeVariant;
  heading: string;
  body?: string;
  /** A label + action hook the UI renders as a button. */
  action?: { label: string; run: () => void };
  /** Persistent notices never auto-dismiss; the user may still dismiss them. */
  persistent: boolean;
}

let nextId = 1;

export class NoticeStore {
  private notices: Notice[] = [];
  private listeners = new Set<() => void>();

  subscribe(cb: () => void): () => void {
    this.listeners.add(cb);
    return () => this.listeners.delete(cb);
  }
  get(): Notice[] {
    return this.notices;
  }
  private emit(): void {
    for (const cb of this.listeners) cb();
  }

  add(n: Omit<Notice, 'id'>): number {
    const id = nextId++;
    this.notices = [...this.notices, { ...n, id }];
    this.emit();
    return id;
  }
  dismiss(id: number): void {
    this.notices = this.notices.filter((n) => n.id !== id);
    this.emit();
  }
  clear(): void {
    this.notices = [];
    this.emit();
  }

  info(heading: string, body?: string): number {
    return this.add({ variant: 'info', heading, body, persistent: false });
  }
  attention(heading: string, body?: string, action?: Notice['action']): number {
    return this.add({ variant: 'attention', heading, body, action, persistent: true });
  }
  danger(heading: string, body?: string, action?: Notice['action']): number {
    return this.add({ variant: 'danger', heading, body, action, persistent: true });
  }
}
