// Local, session-scoped pseudonym vault.
// Maps normalized detected entities to canonical `[TYPE_N]` tokens strictly in memory.
// Password fields are keyed semantically by field ID and never store raw values.
import type { PiiEntityType } from './types';
import { PrivacyError } from './types';
import { normalizeEntityValue } from './validation';

const TOKEN_PREFIX: Record<PiiEntityType, string> = {
  EMAIL: 'EMAIL',
  PHONE: 'PHONE',
  CARD: 'CARD',
  PAN: 'PAN',
  AADHAAR: 'AADHAAR',
  GSTIN: 'GSTIN',
  IFSC: 'IFSC',
  UPI: 'UPI',
  API_KEY: 'API_KEY',
  CREDENTIAL: 'CREDENTIAL',
  PASSWORD: 'PASSWORD',
  SECRET_FIELD: 'SECRET',
};

const CANONICAL_TOKEN_RE = /^\[(?:EMAIL|PHONE|CARD|PAN|AADHAAR|GSTIN|IFSC|UPI|API_KEY|CREDENTIAL|PASSWORD|SECRET)_[1-9]\d*\]$/;

export function isCanonicalToken(value: string): boolean {
  return CANONICAL_TOKEN_RE.test(value);
}

export class PseudonymVault {
  readonly sessionId: string;
  #counters = new Map<string, number>();
  /** Maps `type\0normalizedValue` -> canonical token. */
  #entityToToken = new Map<string, string>();
  /** Maps canonical token -> `type\0normalizedValue`. */
  #tokenToKey = new Map<string, string>();
  /** Raw surface forms observed locally (for leak detection ONLY; never serialized). */
  #rawForms = new Set<string>();
  /** Digit-only forms for numeric PII (CARD/AADHAAR/PHONE) to catch reformatted leaks. */
  #digitForms = new Set<string>();

  constructor(sessionId: string) {
    this.sessionId = sessionId;
  }

  /**
   * Returns the canonical token for a detected non-password entity, assigning a new sequential
   * token if not previously seen in this session.
   */
  tokenize(type: PiiEntityType, rawValue: string, normalizedOverride?: string): string {
    if (type === 'PASSWORD') {
      throw new PrivacyError(
        'PASSWORD_VALUE_REJECTED',
        'Password values must never be passed to PseudonymVault.tokenize; use tokenizeSemanticField instead.',
        ['PASSWORD'],
      );
    }
    const trimmed = rawValue.trim();
    if (!trimmed) {
      throw new PrivacyError('DETECTION_INVALID', `Empty value cannot be tokenized for ${type}.`, [type]);
    }
    const normalized = normalizedOverride ?? normalizeEntityValue(type, trimmed);
    const key = `${type}\0${normalized}`;
    const existing = this.#entityToToken.get(key);
    if (existing) {
      this.#rememberLeakCheckForm(type, trimmed, normalized);
      return existing;
    }
    const prefix = TOKEN_PREFIX[type];
    const next = (this.#counters.get(prefix) ?? 0) + 1;
    this.#counters.set(prefix, next);
    const token = `[${prefix}_${next}]`;
    this.#entityToToken.set(key, token);
    this.#tokenToKey.set(token, key);
    this.#rememberLeakCheckForm(type, trimmed, normalized);
    return token;
  }

  /**
   * Assigns a stable canonical token to a password or semantic secret field using ONLY its
   * field identifier (never its value).
   */
  tokenizeSemanticField(type: 'PASSWORD' | 'SECRET_FIELD', fieldKey: string): string {
    const key = `${type}\0semantic:${fieldKey}`;
    const existing = this.#entityToToken.get(key);
    if (existing) return existing;
    const prefix = TOKEN_PREFIX[type];
    const next = (this.#counters.get(prefix) ?? 0) + 1;
    this.#counters.set(prefix, next);
    const token = `[${prefix}_${next}]`;
    this.#entityToToken.set(key, token);
    this.#tokenToKey.set(token, key);
    return token;
  }

  #rememberLeakCheckForm(type: PiiEntityType, raw: string, normalized: string): void {
    // Only track sufficiently specific strings to avoid false-positive collisions on short tokens.
    if (raw.length >= 4) this.#rawForms.add(raw);
    if (normalized.length >= 4) this.#rawForms.add(normalized);
    if (type === 'CARD' || type === 'AADHAAR' || type === 'PHONE') {
      const digits = raw.replace(/\D/g, '');
      if (digits.length >= 10) this.#digitForms.add(digits);
    }
  }

  /** Checks whether `text` leaks any raw entity previously tokenized in this session. */
  containsRawValue(text: string): boolean {
    if (!text) return false;
    const lower = text.toLowerCase();
    for (const raw of this.#rawForms) {
      if (text.includes(raw)) return true;
      if (raw.length >= 6 && lower.includes(raw.toLowerCase())) return true;
    }
    if (this.#digitForms.size > 0) {
      // Collapse spaces/hyphens between digits to detect reformatted numeric PII leaks.
      const compact = text.replace(/(?<=\d)[\s-]+(?=\d)/g, '');
      for (const digits of this.#digitForms) {
        if (compact.includes(digits)) return true;
      }
    }
    return false;
  }

  /** Returns the set of canonical tokens issued in this session (safe metadata). */
  tokens(): string[] {
    return [...this.#tokenToKey.keys()];
  }

  get size(): number {
    return this.#entityToToken.size;
  }

  /** Clears all in-memory mappings and counters when a session resets or closes. */
  reset(): void {
    this.#counters.clear();
    this.#entityToToken.clear();
    this.#tokenToKey.clear();
    this.#rawForms.clear();
    this.#digitForms.clear();
  }

  /** Prevents accidental serialization of raw-to-token mappings to remote models or logs. */
  toJSON(): { redacted: true; sessionId: string; count: number } {
    return { redacted: true, sessionId: this.sessionId, count: this.#entityToToken.size };
  }
}
