// Local PII detection: FieldSemanticAnalyzer, RuleBasedDetector, pluggable DetectorAdapter, and DetectionFusion.
// Runs entirely locally with zero external network or model calls.
import type {
  DetectedSpan,
  DetectionSource,
  FieldSemanticInput,
  FieldSemantics,
  PiiEntityType,
} from './types';
import {
  isValidEmail,
  isValidGstin,
  isValidIfsc,
  isValidPan,
  isValidPhone,
  isValidUpi,
  luhnCheck,
  normalizeEntityValue,
  snapUtf16Span,
  verhoeffCheck,
} from './validation';

/** Interface implemented by local rule-based and future ML/OCR/visual detectors. */
export interface PiiDetector {
  readonly id: string;
  readonly source: DetectionSource;
  detect(text: string, context?: DetectorContext): DetectedSpan[];
}

/** Optional adapter interface for future detectors (e.g., local NER, OCR, visual models). */
export interface DetectorAdapter extends PiiDetector {
  readonly source: 'adapter';
  readonly supportsVisual?: boolean;
}

export interface DetectorContext {
  fieldSemantics?: FieldSemantics;
  nearbyText?: string;
}

// --- FieldSemanticAnalyzer -----------------------------------------------------------------------------------------

const PASSWORD_AUTOCOMPLETE = /(^|\s)(current-password|new-password)(\s|$)/i;
const SECRET_AUTOCOMPLETE = /(^|\s)(cc-number|cc-csc|cc-exp|cc-exp-month|cc-exp-year|one-time-code)(\s|$)/i;

const SEMANTIC_RULES: ReadonlyArray<{ type: PiiEntityType; pattern: RegExp; reason: string; confidence: number }> = [
  {
    type: 'PASSWORD',
    pattern: /\b(password|passwd|passphrase|pwd|pin.?code|login.?pin)\b/i,
    reason: 'password keyword',
    confidence: 0.95,
  },
  {
    type: 'SECRET_FIELD',
    pattern:
      /\b(cvv|cvc|csc|security.?code|one.?time|otp|totp|2fa|mfa|two.?factor|verif(?:y|ication).?code|auth(?:entication|enticator|orization)?.?code|passcode|recovery.?code)\b/i,
    reason: 'secret/otp keyword',
    confidence: 0.95,
  },
  {
    type: 'API_KEY',
    pattern: /\b(api[_\s-]?key|access[_\s-]?token|secret[_\s-]?key|private[_\s-]?key|client[_\s-]?secret|bearer[_\s-]?token|auth[_\s-]?token)\b/i,
    reason: 'credential/api-key keyword',
    confidence: 0.92,
  },
  {
    type: 'CARD',
    pattern: /\b(card[_\s-]?num(?:ber)?|cc[_\s-]?num(?:ber)?|credit[_\s-]?card|debit[_\s-]?card|payment[_\s-]?card|pan[_\s-]?number.?card)\b/i,
    reason: 'payment card keyword',
    confidence: 0.9,
  },
  {
    type: 'AADHAAR',
    pattern: /\b(aadhaar|aadhar|uidai)\b/i,
    reason: 'aadhaar keyword',
    confidence: 0.9,
  },
  {
    type: 'GSTIN',
    pattern: /\b(gstin|gst[_\s-]?(?:no|num|number|id))\b/i,
    reason: 'gstin keyword',
    confidence: 0.9,
  },
  {
    type: 'PAN',
    pattern: /\b(pan[_\s-]?(?:no|num|number|card|id)?|permanent[_\s-]?account)\b/i,
    reason: 'pan keyword',
    confidence: 0.85,
  },
  {
    type: 'IFSC',
    pattern: /\b(ifsc[_\s-]?(?:code|no|number)?)\b/i,
    reason: 'ifsc keyword',
    confidence: 0.88,
  },
  {
    type: 'UPI',
    pattern: /\b(upi[_\s-]?(?:id|vpa|handle|address)?|vpa)\b/i,
    reason: 'upi keyword',
    confidence: 0.88,
  },
  {
    type: 'EMAIL',
    pattern: /\b(e-?mail|email[_\s-]?address)\b/i,
    reason: 'email keyword',
    confidence: 0.82,
  },
  {
    type: 'PHONE',
    pattern: /\b(phone|mobile|cell|telephone|tel|contact[_\s-]?num(?:ber)?|whatsapp)\b/i,
    reason: 'phone keyword',
    confidence: 0.8,
  },
];

export class FieldSemanticAnalyzer {
  analyze(input: FieldSemanticInput): FieldSemantics {
    const tag = input.tag.toLowerCase();
    const type = input.type?.toLowerCase() ?? '';
    const autocomplete = input.autocomplete?.toLowerCase() ?? '';
    const reasons: string[] = [];

    // Strict password rule: semantic only, never inspects any field value.
    if (type === 'password' || PASSWORD_AUTOCOMPLETE.test(autocomplete)) {
      if (type === 'password') reasons.push('input type=password');
      if (PASSWORD_AUTOCOMPLETE.test(autocomplete)) reasons.push(`autocomplete=${autocomplete}`);
      return {
        tag,
        isPassword: true,
        isSecretField: true,
        isSensitive: true,
        inferredType: 'PASSWORD',
        confidence: 1,
        reasons,
      };
    }

    if (autocomplete.includes('cc-number')) {
      return {
        tag,
        isPassword: false,
        isSecretField: true,
        isSensitive: true,
        inferredType: 'CARD',
        confidence: 0.99,
        reasons: [`autocomplete=${autocomplete}`],
      };
    }

    if (SECRET_AUTOCOMPLETE.test(autocomplete)) {
      return {
        tag,
        isPassword: false,
        isSecretField: true,
        isSensitive: true,
        inferredType: 'SECRET_FIELD',
        confidence: 0.99,
        reasons: [`autocomplete=${autocomplete}`],
      };
    }

    if (type === 'email' || /(^|\s)email(\s|$)/.test(autocomplete)) {
      reasons.push(type === 'email' ? 'input type=email' : 'autocomplete=email');
      return {
        tag,
        isPassword: false,
        isSecretField: false,
        isSensitive: true,
        inferredType: 'EMAIL',
        confidence: 0.92,
        reasons,
      };
    }

    if (type === 'tel' || /(^|\s)tel/.test(autocomplete)) {
      reasons.push(type === 'tel' ? 'input type=tel' : `autocomplete=${autocomplete}`);
      return {
        tag,
        isPassword: false,
        isSecretField: false,
        isSensitive: true,
        inferredType: 'PHONE',
        confidence: 0.9,
        reasons,
      };
    }

    // Aggregate attribute and nearby structural signals.
    const signals = [
      input.name ?? '',
      input.id ?? '',
      ...(input.labels ?? []),
      input.ariaLabel ?? '',
      input.placeholder ?? '',
      input.nearbyText ?? '',
      input.formAction ?? '',
    ]
      .filter(Boolean)
      .join(' ');

    for (const rule of SEMANTIC_RULES) {
      if (rule.pattern.test(signals)) {
        const isPassword = rule.type === 'PASSWORD';
        const isSecret = isPassword || rule.type === 'SECRET_FIELD' || rule.type === 'API_KEY' || rule.type === 'CARD';
        reasons.push(rule.reason);
        if (input.isContentEditable) reasons.push('contenteditable');
        return {
          tag,
          isPassword,
          isSecretField: isSecret,
          isSensitive: true,
          inferredType: rule.type,
          confidence: rule.confidence,
          reasons,
        };
      }
    }

    if (input.isContentEditable) reasons.push('contenteditable');
    if (input.formRole) reasons.push(`formRole=${input.formRole}`);
    if (input.formMethod) reasons.push(`formMethod=${input.formMethod}`);

    return {
      tag,
      isPassword: false,
      isSecretField: false,
      isSensitive: false,
      confidence: 0,
      reasons,
    };
  }
}

// --- RuleBasedDetector ---------------------------------------------------------------------------------------------

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}/g;
const GSTIN_RE = /\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b/gi;
const PAN_RE = /\b[A-Z]{5}[0-9]{4}[A-Z]\b/gi;
const IFSC_RE = /\b[A-Z]{4}0[A-Z0-9]{6}\b/gi;
// Aadhaar-like: 12 digits optionally grouped 4-4-4 with spaces or hyphens.
const AADHAAR_RE = /(?<!\d)(?:[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}|[2-9]\d{11})(?!\d)/g;
// Card-like: 13-19 digits with optional spaces or hyphens (4-4-4-4, 4-6-5, etc.).
const CARD_RE = /(?<!\d)(?:\d[\s-]?){12,18}\d(?!\d)/g;
// Phone-like candidates (validated strictly by isValidPhone).
const PHONE_RE = /(?<![A-Za-z0-9])(?:\+\d{1,3}[\s-]?)?(?:\(\d{3}\)[\s-]?|\d{3,5}[\s-])\d{3,5}[\s-]?\d{4,5}(?![A-Za-z0-9])|\+91[6-9]\d{9}(?!\d)|(?<!\d)[6-9]\d{9}(?!\d)/g;
// UPI candidates (`handle@provider` without dot in provider).
const UPI_RE = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._-]{2,256}@[A-Za-z0-9]{2,64}(?![A-Za-z0-9.])/g;

// API key and credential patterns.
const API_KEY_PATTERNS: ReadonlyArray<{ type: PiiEntityType; regex: RegExp; reason: string; confidence: number }> = [
  {
    type: 'CREDENTIAL',
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    reason: 'PEM private key block',
    confidence: 0.99,
  },
  {
    type: 'API_KEY',
    regex: /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g,
    reason: 'sk- API key pattern',
    confidence: 0.97,
  },
  {
    type: 'API_KEY',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    reason: 'AWS access key ID',
    confidence: 0.97,
  },
  {
    type: 'API_KEY',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g,
    reason: 'GitHub token',
    confidence: 0.98,
  },
  {
    type: 'API_KEY',
    regex: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g,
    reason: 'GitHub fine-grained PAT',
    confidence: 0.98,
  },
  {
    type: 'API_KEY',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    reason: 'Google API key',
    confidence: 0.97,
  },
  {
    type: 'API_KEY',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    reason: 'Slack token',
    confidence: 0.96,
  },
  {
    type: 'CREDENTIAL',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    reason: 'JWT token',
    confidence: 0.95,
  },
  {
    type: 'CREDENTIAL',
    regex: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*/g,
    reason: 'Bearer authorization token',
    confidence: 0.94,
  },
  {
    type: 'CREDENTIAL',
    regex: /\b(?:api[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|secret[_-]?key)\s*[:=]\s*["']?([A-Za-z0-9._~+/-]{12,})["']?/gi,
    reason: 'credential key-value assignment',
    confidence: 0.88,
  },
];

function pushSpan(
  out: DetectedSpan[],
  text: string,
  type: PiiEntityType,
  start: number,
  end: number,
  confidence: number,
  source: DetectionSource,
  reason: string,
): void {
  const snapped = snapUtf16Span(text, start, end);
  if (snapped.end <= snapped.start) return;
  const rawValue = text.slice(snapped.start, snapped.end);
  out.push({
    type,
    start: snapped.start,
    end: snapped.end,
    rawValue,
    normalizedValue: normalizeEntityValue(type, rawValue),
    confidence,
    source,
    reason,
  });
}

function isWordBoundaryAround(text: string, start: number, end: number): boolean {
  const before = start > 0 ? text[start - 1] : '';
  const after = end < text.length ? text[end] : '';
  if (before && /[A-Za-z0-9]/.test(before)) return false;
  if (after && /[A-Za-z0-9]/.test(after)) return false;
  return true;
}

export class RuleBasedDetector implements PiiDetector {
  readonly id = 'rule-based-v1';
  readonly source = 'rule' as const;

  detect(text: string, context?: DetectorContext): DetectedSpan[] {
    if (!text) return [];
    const spans: DetectedSpan[] = [];
    const ctxText = `${context?.nearbyText ?? ''} ${context?.fieldSemantics?.reasons.join(' ') ?? ''}`;
    const hasPhoneContext = context?.fieldSemantics?.inferredType === 'PHONE' || /\b(phone|mobile|tel|contact|whatsapp)\b/i.test(ctxText);
    const hasUpiContext = context?.fieldSemantics?.inferredType === 'UPI' || /\b(upi|vpa|bhim|gpay|phonepe|paytm)\b/i.test(ctxText);
    const hasAadhaarContext = context?.fieldSemantics?.inferredType === 'AADHAAR' || /\b(aadhaar|aadhar|uidai)\b/i.test(ctxText);
    const hasIfscContext = context?.fieldSemantics?.inferredType === 'IFSC' || /\b(ifsc|branch|bank)\b/i.test(ctxText);

    // 1. Credentials & API keys (high specificity).
    for (const rule of API_KEY_PATTERNS) {
      rule.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.regex.exec(text)) !== null) {
        // For key=value assignments, redact only the secret value portion when captured in group 1.
        if (match[1] && rule.reason === 'credential key-value assignment') {
          const valIdx = match[0].indexOf(match[1]);
          if (valIdx >= 0) {
            pushSpan(
              spans,
              text,
              rule.type,
              match.index + valIdx,
              match.index + valIdx + match[1].length,
              rule.confidence,
              this.source,
              rule.reason,
            );
            continue;
          }
        }
        pushSpan(spans, text, rule.type, match.index, match.index + match[0].length, rule.confidence, this.source, rule.reason);
      }
    }

    // 2. Emails.
    EMAIL_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = EMAIL_RE.exec(text)) !== null) {
      if (isValidEmail(match[0])) {
        pushSpan(spans, text, 'EMAIL', match.index, match.index + match[0].length, 0.96, this.source, 'email format');
      }
    }

    // 3. GSTIN (before PAN so GSTIN takes precedence over embedded PAN).
    GSTIN_RE.lastIndex = 0;
    while ((match = GSTIN_RE.exec(text)) !== null) {
      if (isValidGstin(match[0])) {
        pushSpan(spans, text, 'GSTIN', match.index, match.index + match[0].length, 0.97, this.source, 'gstin mod-36');
      }
    }

    // 4. PAN.
    PAN_RE.lastIndex = 0;
    while ((match = PAN_RE.exec(text)) !== null) {
      if (isValidPan(match[0]) && isWordBoundaryAround(text, match.index, match.index + match[0].length)) {
        pushSpan(spans, text, 'PAN', match.index, match.index + match[0].length, 0.93, this.source, 'pan format');
      }
    }

    // 5. IFSC.
    IFSC_RE.lastIndex = 0;
    while ((match = IFSC_RE.exec(text)) !== null) {
      if (isValidIfsc(match[0]) && isWordBoundaryAround(text, match.index, match.index + match[0].length)) {
        pushSpan(
          spans,
          text,
          'IFSC',
          match.index,
          match.index + match[0].length,
          hasIfscContext ? 0.94 : 0.85,
          this.source,
          'ifsc format',
        );
      }
    }

    // 6. Payment card numbers (Luhn validated).
    CARD_RE.lastIndex = 0;
    while ((match = CARD_RE.exec(text)) !== null) {
      const candidate = match[0].trim();
      const start = match.index + match[0].indexOf(candidate);
      const end = start + candidate.length;
      // Reject strings with excessive non-digit separators (e.g., dates or multi-part IDs).
      if (/^[\d\s-]+$/.test(candidate) && luhnCheck(candidate)) {
        pushSpan(spans, text, 'CARD', start, end, 0.96, this.source, 'luhn check');
      }
    }

    // 7. Aadhaar-like identifiers (Verhoeff validated).
    AADHAAR_RE.lastIndex = 0;
    while ((match = AADHAAR_RE.exec(text)) !== null) {
      if (verhoeffCheck(match[0])) {
        pushSpan(
          spans,
          text,
          'AADHAAR',
          match.index,
          match.index + match[0].length,
          hasAadhaarContext ? 0.98 : 0.9,
          this.source,
          'verhoeff check',
        );
      }
    }

    // 8. UPI IDs.
    UPI_RE.lastIndex = 0;
    while ((match = UPI_RE.exec(text)) !== null) {
      // Skip if followed by a dot + TLD (it's an email address).
      const after = text.slice(match.index + match[0].length);
      if (/^\.[A-Za-z]{2,}/.test(after)) continue;
      if (isValidUpi(match[0], hasUpiContext)) {
        pushSpan(spans, text, 'UPI', match.index, match.index + match[0].length, hasUpiContext ? 0.95 : 0.9, this.source, 'upi handle');
      }
    }

    // 9. Phone numbers.
    PHONE_RE.lastIndex = 0;
    while ((match = PHONE_RE.exec(text)) !== null) {
      const raw = match[0];
      // Avoid matching a 10-digit slice inside a 12-digit Aadhaar or card number (fusion also handles this).
      if (isValidPhone(raw, hasPhoneContext)) {
        pushSpan(
          spans,
          text,
          'PHONE',
          match.index,
          match.index + raw.length,
          hasPhoneContext ? 0.93 : 0.84,
          this.source,
          'phone format',
        );
      }
    }

    return spans;
  }
}

// --- DetectionFusion -----------------------------------------------------------------------------------------------

const TYPE_PRIORITY: Record<PiiEntityType, number> = {
  PASSWORD: 100,
  CREDENTIAL: 95,
  API_KEY: 94,
  SECRET_FIELD: 92,
  GSTIN: 90, // Beats embedded PAN
  CARD: 88,
  EMAIL: 85,
  UPI: 84,
  AADHAAR: 82,
  PAN: 80,
  IFSC: 78,
  PHONE: 75,
};

/**
 * Merges detections from one or more detectors into sorted, non-overlapping spans.
 * Breaks ties by entity priority, confidence, then span length.
 */
export class DetectionFusion {
  readonly #detectors: PiiDetector[];
  readonly #minConfidence: number;

  constructor(detectors: PiiDetector[] = [new RuleBasedDetector()], minConfidence = 0.6) {
    this.#detectors = [...detectors];
    this.#minConfidence = minConfidence;
  }

  addAdapter(adapter: DetectorAdapter): void {
    this.#detectors.push(adapter);
  }

  detect(text: string, context?: DetectorContext): DetectedSpan[] {
    if (!text) return [];
    const candidates: DetectedSpan[] = [];
    for (const detector of this.#detectors) {
      const found = detector.detect(text, context);
      if (!Array.isArray(found)) continue;
      for (const span of found) {
        if (
          typeof span.start !== 'number' ||
          typeof span.end !== 'number' ||
          span.start < 0 ||
          span.end > text.length ||
          span.end <= span.start
        ) {
          continue;
        }
        if (span.confidence < this.#minConfidence) continue;
        candidates.push(span);
      }
    }
    if (candidates.length <= 1) return candidates;

    // Sort highest priority / confidence / length first, then greedy non-overlapping selection.
    const ranked = [...candidates].sort((a, b) => {
      const pDiff = (TYPE_PRIORITY[b.type] ?? 0) - (TYPE_PRIORITY[a.type] ?? 0);
      if (pDiff !== 0) return pDiff;
      if (b.confidence !== a.confidence) return b.confidence - a.confidence;
      const lenDiff = b.end - b.start - (a.end - a.start);
      if (lenDiff !== 0) return lenDiff;
      return a.start - b.start;
    });

    const chosen: DetectedSpan[] = [];
    for (const span of ranked) {
      const overlaps = chosen.some(c => span.start < c.end && span.end > c.start);
      if (!overlaps) chosen.push(span);
    }

    // Return in ascending UTF-16 offset order.
    return chosen.sort((a, b) => a.start - b.start || a.end - b.end);
  }
}
