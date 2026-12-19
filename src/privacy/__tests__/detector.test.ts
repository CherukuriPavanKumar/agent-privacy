import { describe, expect, it } from 'vitest';
import {
  DetectionFusion,
  FieldSemanticAnalyzer,
  isValidGstin,
  isValidIfsc,
  isValidPan,
  isValidPhone,
  isValidUpi,
  luhnCheck,
  RuleBasedDetector,
  verhoeffCheck,
} from '../index';
import type { DetectorAdapter } from '../index';

describe('validation helpers', () => {
  it('validates Luhn card numbers and rejects invalid/repeated ones', () => {
    expect(luhnCheck('4532 0151 1283 0366')).toBe(true);
    expect(luhnCheck('5425-2334-3010-9903')).toBe(true);
    expect(luhnCheck('4111-1111-1111-1112')).toBe(false);
    expect(luhnCheck('0000000000000000')).toBe(false);
    expect(luhnCheck('123456')).toBe(false);
  });

  it('validates Aadhaar-like 12-digit numbers with Verhoeff checksum', () => {
    expect(verhoeffCheck('2345 6789 0124')).toBe(true);
    expect(verhoeffCheck('567812345678')).toBe(true);
    expect(verhoeffCheck('123456789012')).toBe(false);
    expect(verhoeffCheck('234567890125')).toBe(false);
    expect(verhoeffCheck('034567890124')).toBe(false); // leading 0 invalid
  });

  it('validates PAN, GSTIN (mod-36), IFSC, UPI, and phone formats', () => {
    expect(isValidPan('ABCDE1234F')).toBe(true);
    expect(isValidPan('12345ABCD6')).toBe(false);
    expect(isValidPan('AAAAA1234A')).toBe(false);

    expect(isValidGstin('27ABCDE1234F1Z0')).toBe(true);
    expect(isValidGstin('29PQRST5678L1ZW')).toBe(true);
    expect(isValidGstin('27ABCDE1234F1Z9')).toBe(false); // wrong check digit
    expect(isValidGstin('98ABCDE1234F1Z0')).toBe(false); // invalid state code

    expect(isValidIfsc('SBIN0001234')).toBe(true);
    expect(isValidIfsc('SBIN1001234')).toBe(false); // 5th char must be 0

    expect(isValidUpi('john.rao@okhdfcbank')).toBe(true);
    expect(isValidUpi('john.rao@example.com')).toBe(false); // email, not UPI
    expect(isValidUpi('custom@mybank', true)).toBe(true);

    expect(isValidPhone('+919876543210')).toBe(true);
    expect(isValidPhone('+91 98765 43210')).toBe(true);
    expect(isValidPhone('+1 (415) 555-0199')).toBe(true);
    expect(isValidPhone('2026-12-19')).toBe(false);
    expect(isValidPhone('12345')).toBe(false);
    expect(isValidPhone('0000000000')).toBe(false);
  });
});

describe('RuleBasedDetector and DetectionFusion', () => {
  const detector = new RuleBasedDetector();
  const fusion = new DetectionFusion([detector]);

  it('detects all M1 synthetic PII types accurately', () => {
    const text = [
      'Email: john.rao@example.com',
      'Phone: +919876543210',
      'Card: 4532 0151 1283 0366',
      'PAN: ABCDE1234F',
      'Aadhaar: 2345 6789 0124',
      'GSTIN: 27ABCDE1234F1Z0',
      'IFSC: SBIN0001234',
      'UPI: john.rao@okhdfcbank',
      'Key: sk-proj-SYNTHETICCANARY9876543210abcdef',
    ].join(' | ');

    const spans = fusion.detect(text);
    const types = new Set(spans.map(s => s.type));
    expect(types.has('EMAIL')).toBe(true);
    expect(types.has('PHONE')).toBe(true);
    expect(types.has('CARD')).toBe(true);
    expect(types.has('PAN')).toBe(true);
    expect(types.has('AADHAAR')).toBe(true);
    expect(types.has('GSTIN')).toBe(true);
    expect(types.has('IFSC')).toBe(true);
    expect(types.has('UPI')).toBe(true);
    expect(types.has('API_KEY')).toBe(true);

    // Ensure GSTIN takes precedence over the embedded PAN and spans do not overlap.
    expect(spans.some(s => s.rawValue === '27ABCDE1234F1Z0' && s.type === 'GSTIN')).toBe(true);
    for (let i = 1; i < spans.length; i++) {
      expect(spans[i].start).toBeGreaterThanOrEqual(spans[i - 1].end);
    }
  });

  it('avoids false positives on ordinary numbers, dates, prices, and invalid decoys', () => {
    const text =
      'Order #849201 placed on 2026-12-19 at 10:32:45. Amount INR 14,599.00. Zip 560001. Qty 42. Decoy 123456789012 and 4111-1111-1111-1112.';
    const spans = fusion.detect(text);
    expect(spans).toHaveLength(0);
  });

  it('detects common credential patterns (AWS, GitHub, JWT, key=value)', () => {
    const text =
      'aws=AKIAIOSFODNN7EXAMPLE gh=ghp_1234567890abcdefghijklmnopqrstuvwxyz api_key="my_super_secret_token_value_123"';
    const spans = fusion.detect(text);
    expect(spans.some(s => s.type === 'API_KEY' && s.rawValue.startsWith('AKIA'))).toBe(true);
    expect(spans.some(s => s.type === 'API_KEY' && s.rawValue.startsWith('ghp_'))).toBe(true);
    expect(spans.some(s => s.type === 'CREDENTIAL' && s.rawValue === 'my_super_secret_token_value_123')).toBe(true);
  });

  it('supports pluggable DetectorAdapter extensions', () => {
    const custom: DetectorAdapter = {
      id: 'mock-adapter',
      source: 'adapter',
      detect(text) {
        const idx = text.indexOf('CUSTOM_SECRET_ID');
        if (idx < 0) return [];
        return [
          {
            type: 'CREDENTIAL',
            start: idx,
            end: idx + 'CUSTOM_SECRET_ID'.length,
            rawValue: 'CUSTOM_SECRET_ID',
            normalizedValue: 'CUSTOM_SECRET_ID',
            confidence: 0.99,
            source: 'adapter',
          },
        ];
      },
    };
    const extensible = new DetectionFusion([detector, custom]);
    const spans = extensible.detect('Ref CUSTOM_SECRET_ID ok');
    expect(spans).toHaveLength(1);
    expect(spans[0].source).toBe('adapter');
  });
});

describe('FieldSemanticAnalyzer', () => {
  const analyzer = new FieldSemanticAnalyzer();

  it('classifies password fields strictly from semantics', () => {
    const byType = analyzer.analyze({ tag: 'input', type: 'password', name: 'x' });
    expect(byType.isPassword).toBe(true);
    expect(byType.inferredType).toBe('PASSWORD');

    const byAutocomplete = analyzer.analyze({ tag: 'input', type: 'text', autocomplete: 'new-password' });
    expect(byAutocomplete.isPassword).toBe(true);
  });

  it('analyzes autocomplete, labels, aria-label, placeholder, and nearby text', () => {
    expect(analyzer.analyze({ tag: 'input', autocomplete: 'cc-number' }).inferredType).toBe('CARD');
    expect(analyzer.analyze({ tag: 'input', autocomplete: 'one-time-code' }).isSecretField).toBe(true);
    expect(analyzer.analyze({ tag: 'input', labels: ['Permanent Account Number (PAN)'] }).inferredType).toBe('PAN');
    expect(analyzer.analyze({ tag: 'input', ariaLabel: 'Enter UPI VPA' }).inferredType).toBe('UPI');
    expect(analyzer.analyze({ tag: 'div', isContentEditable: true, nearbyText: 'Customer Email' }).inferredType).toBe(
      'EMAIL',
    );
  });
});
