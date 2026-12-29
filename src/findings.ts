import { isPlainObject } from './codec.js';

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

/**
 * Validates an x402 `extensions` map: when present it must be a plain object,
 * and each extension value should itself be an object. Non-object values are
 * only a warning so unknown extensions are not rejected outright.
 */
export function checkExtensions(extensions: unknown, out: Findings): void {
  if (extensions === undefined) return;
  if (!isPlainObject(extensions)) {
    out.error('INVALID_EXTENSIONS', 'extensions must be an object when present', 'extensions');
    return;
  }
  for (const [name, value] of Object.entries(extensions)) {
    if (!isPlainObject(value)) {
      out.warning('INVALID_EXTENSION_VALUE', `extension ${JSON.stringify(name)} should be an object`, 'extensions.' + name);
    }
  }
}
