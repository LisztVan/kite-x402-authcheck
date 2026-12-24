export type Severity = 'error' | 'warning';

export interface Finding {
  severity: Severity;
  /** Stable machine-readable code, e.g. RECIPIENT_MISMATCH. */
  code: string;
  message: string;
  /** Dotted path of the field the finding is about, when applicable. */
  path?: string;
}

export class Findings {
  readonly items: Finding[] = [];

  error(code: string, message: string, path?: string): void {
    this.items.push({ severity: 'error', code, message, ...(path ? { path } : {}) });
  }

  warning(code: string, message: string, path?: string): void {
    this.items.push({ severity: 'warning', code, message, ...(path ? { path } : {}) });
  }

  get ok(): boolean {
    return !this.items.some((f) => f.severity === 'error');
  }
}
