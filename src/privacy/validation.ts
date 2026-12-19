// Realistic local validators for PII formats so ordinary numbers and identifiers are not falsely flagged.

/** Standard Luhn checksum for payment card numbers (13-19 digits, rejects trivial repeated digits). */
export function luhnCheck(raw: string): boolean {
  const digits = raw.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  // Reject all-identical digit strings (e.g., 0000000000000000).
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

// Verhoeff multiplication table (dihedral group D5).
const VERHOEFF_D: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

// Verhoeff permutation table.
const VERHOEFF_P: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

/** Verhoeff checksum used by 12-digit Aadhaar numbers (first digit must be 2-9). */
export function verhoeffCheck(raw: string): boolean {
  const digits = raw.replace(/\D/g, '');
  if (digits.length !== 12) return false;
  if (digits[0] === '0' || digits[0] === '1') return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  let c = 0;
  for (let i = 0; i < digits.length; i++) {
    const d = digits.charCodeAt(digits.length - 1 - i) - 48;
    c = VERHOEFF_D[c][VERHOEFF_P[i % 8][d]];
  }
  return c === 0;
}

/** Validates Indian PAN format: 5 uppercase letters, 4 digits, 1 uppercase letter. */
export function isValidPan(raw: string): boolean {
  const s = raw.trim().toUpperCase();
  if (!/^[A-Z]{5}[0-9]{4}[A-Z]$/.test(s)) return false;
  // Reject trivial placeholder sequences of identical letters.
  if (/^([A-Z])\1{4}/.test(s)) return false;
  return true;
}

const GSTIN_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';

/** Validates Indian GSTIN format, state code, embedded PAN, and mod-36 check digit. */
export function isValidGstin(raw: string): boolean {
  const s = raw.trim().toUpperCase();
  if (!/^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/.test(s)) return false;
  const state = Number(s.slice(0, 2));
  const validState = (state >= 1 && state <= 38) || state === 97 || state === 99;
  if (!validState) return false;
  if (!isValidPan(s.slice(2, 12))) return false;
  // GSTIN mod-36 Luhn-like check digit over first 14 chars.
  let factor = 2;
  let sum = 0;
  for (let i = 13; i >= 0; i--) {
    const codePoint = GSTIN_ALPHABET.indexOf(s[i]);
    if (codePoint < 0) return false;
    let addend = factor * codePoint;
    factor = factor === 2 ? 1 : 2;
    addend = Math.floor(addend / 36) + (addend % 36);
    sum += addend;
  }
  const remainder = sum % 36;
  const checkCode = (36 - remainder) % 36;
  return s[14] === GSTIN_ALPHABET[checkCode];
}

/** Validates Indian IFSC code: 4 uppercase letters + '0' + 6 alphanumeric chars. */
export function isValidIfsc(raw: string): boolean {
  const s = raw.trim().toUpperCase();
  return /^[A-Z]{4}0[A-Z0-9]{6}$/.test(s);
}

/** Validates email addresses with realistic local/domain constraints. */
export function isValidEmail(raw: string): boolean {
  const s = raw.trim();
  if (s.length > 254 || s.length < 6) return false;
  const at = s.indexOf('@');
  if (at <= 0 || at !== s.lastIndexOf('@')) return false;
  const local = s.slice(0, at);
  const domain = s.slice(at + 1);
  if (local.length > 64 || domain.length > 253) return false;
  if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
  if (!/^[A-Za-z0-9._%+-]+$/.test(local)) return false;
  const labels = domain.split('.');
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1];
  if (!/^[A-Za-z]{2,24}$/.test(tld)) return false;
  return labels.every(l => l.length >= 1 && l.length <= 63 && /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(l));
}

// Known Indian UPI PSP/bank handles (non-exhaustive, covers major providers).
const KNOWN_UPI_HANDLES = new Set([
  'okaxis',
  'okhdfcbank',
  'okicici',
  'oksbi',
  'ybl',
  'ibl',
  'axl',
  'paytm',
  'ptyes',
  'ptaxis',
  'pthdfc',
  'ptsbi',
  'upi',
  'apl',
  'yapl',
  'rapl',
  'axisbank',
  'axisb',
  'icici',
  'hdfcbank',
  'sbi',
  'kotak',
  'barodampay',
  'indus',
  'idfcbank',
  'federal',
  'fbl',
  'rbl',
  'citi',
  'hsbc',
  'jupiteraxis',
  'fi',
  'slice',
  'navi',
  'fam',
  'fampay',
  'postbank',
  'freecharge',
  'airtel',
  'jio',
  'waaxis',
  'wahdfcbank',
  'waicici',
  'wasbi',
  'dbs',
  'cbin',
  'unionbank',
  'pnb',
  'cnrb',
  'boi',
  'indianbank',
  'iob',
  'uco',
  'sib',
  'kvb',
  'tmb',
  'sc',
  'yesbank',
  'yespay',
  'aubank',
  'equitas',
]);

/** Validates UPI IDs (`handle@psp`) without colliding with normal email domains. */
export function isValidUpi(raw: string, hasUpiContext = false): boolean {
  const s = raw.trim().toLowerCase();
  const match = /^([a-z0-9._-]{2,256})@([a-z0-9]{2,64})$/.exec(s);
  if (!match) return false;
  const [, handle, provider] = match;
  // Must not look like a dot-separated domain email.
  if (provider.includes('.')) return false;
  if (KNOWN_UPI_HANDLES.has(provider)) return true;
  // With explicit nearby UPI context (e.g., label "UPI ID"), accept plausible bank handles.
  if (hasUpiContext && /^[a-z][a-z0-9]{1,31}$/.test(provider) && handle.length >= 2) return true;
  return false;
}

/** Validates realistic phone numbers while rejecting arbitrary digit runs, dates, and small IDs. */
export function isValidPhone(raw: string, hasPhoneContext = false): boolean {
  const trimmed = raw.trim();
  // Reject ISO dates and times (e.g., 2026-12-19 or 12:30:00).
  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed) || /^\d{1,2}:\d{2}/.test(trimmed)) return false;
  // Reject strings containing dots or slashes as separators (versions, IPs, dates).
  if (/[./]/.test(trimmed)) return false;
  const digits = trimmed.replace(/\D/g, '');
  if (digits.length < 10 || digits.length > 15) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  // Indian E.164 or 0-prefixed mobile: +91[6-9]XXXXXXXXX or 0[6-9]XXXXXXXXX
  if (/^\+91[\s-]?[6-9]\d{4}[\s-]?\d{5}$/.test(trimmed) || /^\+91[6-9]\d{9}$/.test(trimmed)) return true;
  if (/^91[\s-][6-9]\d{4}[\s-]\d{5}$/.test(trimmed)) return true;
  // General E.164 starting with '+' (at least 10 digits total, valid country code 1-9).
  if (trimmed.startsWith('+') && /^\+[1-9][\d\s()-]{8,19}\d$/.test(trimmed)) return true;
  // Formatted North American / international: (555) 123-4567 or 555-123-4567
  if (/^\(\d{3}\)[\s-]?\d{3}[\s-]\d{4}$/.test(trimmed)) return true;
  if (/^\d{3}[\s-]\d{3}[\s-]\d{4}$/.test(trimmed)) return true;
  // Indian 10-digit mobile grouped 5+5 (e.g., 98765 43210 or 98765-43210)
  if (/^[6-9]\d{4}[\s-]\d{5}$/.test(trimmed)) return true;
  // Bare 10-digit Indian mobile starting with 6-9 when context exists or clear standalone.
  if (digits.length === 10 && /^[6-9]\d{9}$/.test(trimmed) && hasPhoneContext) return true;
  if (hasPhoneContext && digits.length >= 10 && digits.length <= 13) return true;
  return false;
}

/**
 * Ensures UTF-16 code-unit offsets do not split a surrogate pair (important for emoji / astral scripts).
 */
export function snapUtf16Span(text: string, start: number, end: number): { start: number; end: number } {
  let s = Math.max(0, Math.min(text.length, start));
  let e = Math.max(s, Math.min(text.length, end));
  // If start lands on a low surrogate preceded by a high surrogate, step back.
  if (s > 0 && s < text.length) {
    const code = text.charCodeAt(s);
    const prev = text.charCodeAt(s - 1);
    if (code >= 0xdc00 && code <= 0xdfff && prev >= 0xd800 && prev <= 0xdbff) s--;
  }
  // If end lands on a low surrogate preceded by a high surrogate, step forward.
  if (e > 0 && e < text.length) {
    const code = text.charCodeAt(e);
    const prev = text.charCodeAt(e - 1);
    if (code >= 0xdc00 && code <= 0xdfff && prev >= 0xd800 && prev <= 0xdbff) e++;
  }
  return { start: s, end: e };
}

/** Normalizes a detected entity value so equivalent formats map to the same pseudonym token. */
export function normalizeEntityValue(type: string, raw: string): string {
  const trimmed = raw.trim();
  switch (type) {
    case 'EMAIL':
    case 'UPI':
      return trimmed.toLowerCase();
    case 'PAN':
    case 'GSTIN':
    case 'IFSC':
      return trimmed.toUpperCase();
    case 'CARD':
    case 'AADHAAR':
      return trimmed.replace(/\D/g, '');
    case 'PHONE': {
      const digits = trimmed.replace(/\D/g, '');
      // Normalize Indian numbers with or without +91 / 91 prefix consistently.
      if (digits.length === 12 && digits.startsWith('91') && /^[6-9]/.test(digits.slice(2))) {
        return `+${digits}`;
      }
      if (digits.length === 10 && /^[6-9]/.test(digits) && !trimmed.startsWith('+')) {
        return `+91${digits}`;
      }
      return trimmed.startsWith('+') ? `+${digits}` : digits;
    }
    default:
      return trimmed;
  }
}

/** Computes a deterministic non-cryptographic digest (FNV-1a 32-bit hex) for integrity/mutation checks. */
export function fastDigest(input: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}
