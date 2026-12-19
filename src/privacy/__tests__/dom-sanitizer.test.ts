import { describe, expect, it } from 'vitest';
import { computeDomDigest, markRawObservation, PrivacyError, PrivacyLayer } from '../index';
import type { RawFrameObservation } from '../index';

const VIEWPORT = {
  scrollX: 0,
  scrollY: 0,
  width: 1280,
  height: 720,
  contentWidth: 1280,
  contentHeight: 1600,
  scale: 1,
};

function makeFrames(): RawFrameObservation[] {
  return [
    {
      frameId: 'main',
      url: 'https://portal.example.test/profile?email=john.rao@example.com&token=secret123456',
      title: 'Profile for john.rao@example.com',
      captured: true,
      textNodes: [
        {
          nodeId: 'n1',
          frameId: 'main',
          text: 'Hello 🚀🔥 contact john.rao@example.com or JOHN.RAO@EXAMPLE.COM and phone +919876543210.',
          box: { x: 20, y: 40, width: 420, height: 24 },
        },
        {
          nodeId: 'n2',
          frameId: 'main',
          text: 'PAN ABCDE1234F, Aadhaar 2345 6789 0124, Order #849201.',
          box: { x: 20, y: 80, width: 380, height: 24 },
        },
      ],
      fields: [
        {
          fieldId: 'f-email',
          frameId: 'main',
          semantics: { tag: 'input', type: 'email', name: 'email', labels: ['Email'] },
          value: 'john.rao@example.com',
          attributes: { 'aria-label': 'Email john.rao@example.com', placeholder: 'you@example.com' },
          box: { x: 20, y: 120, width: 260, height: 32 },
        },
        {
          fieldId: 'f-pwd',
          frameId: 'main',
          semantics: { tag: 'input', type: 'password', autocomplete: 'current-password', name: 'password', labels: ['Password'] },
          // Even if a buggy caller passes a password value, DomSanitizer MUST discard it semantically.
          value: 'CANARY_PWD_NEVER_SERIALIZE_99!',
          hasValue: true,
          attributes: { 'data-value': 'CANARY_PWD_ATTR_88!' },
          box: { x: 20, y: 165, width: 260, height: 32 },
        },
        {
          fieldId: 'f-textarea',
          frameId: 'main',
          semantics: { tag: 'textarea', name: 'notes', labels: ['Notes'] },
          value: 'Backup card 4532 0151 1283 0366 and UPI john.rao@okhdfcbank',
          box: { x: 20, y: 210, width: 360, height: 64 },
        },
        {
          fieldId: 'f-ce',
          frameId: 'main',
          semantics: { tag: 'div', isContentEditable: true, ariaLabel: 'Case notes' },
          value: 'Updated GSTIN 27ABCDE1234F1Z0 and IFSC SBIN0001234',
          box: { x: 20, y: 290, width: 360, height: 48 },
        },
      ],
      unsupportedRegions: [
        {
          reason: 'canvas',
          frameId: 'main',
          description: 'Signature canvas cannot be scanned by DOM detector.',
          box: { x: 20, y: 360, width: 200, height: 60 },
        },
      ],
    },
    {
      frameId: 'oopif-1',
      url: 'https://thirdparty.example.test/embed',
      isCrossOrigin: true,
      captured: false,
      skipReason: 'Cross-origin frame unavailable',
      textNodes: [],
      fields: [],
    },
  ];
}

describe('DomSanitizer', () => {
  it('sanitizes text nodes, inputs, textareas, contenteditable, attributes, URLs, titles, and Unicode offsets', () => {
    const privacy = new PrivacyLayer({ sessionId: 'dom-test-1' });
    const frames = makeFrames();
    const digest = computeDomDigest(frames);
    const raw = markRawObservation({
      sessionId: 'dom-test-1',
      url: frames[0].url,
      title: frames[0].title!,
      viewport: VIEWPORT,
      frames,
      domDigestBefore: digest,
      domDigestAfter: digest,
      capturedAt: new Date().toISOString(),
    });

    const sanitized = privacy.sanitizeObservation(raw);
    const fullText = JSON.stringify(sanitized);

    // No raw synthetic PII or password canary anywhere in sanitized observation.
    for (const canary of [
      'john.rao@example.com',
      'JOHN.RAO@EXAMPLE.COM',
      'secret123456',
      '+919876543210',
      'ABCDE1234F',
      '2345 6789 0124',
      'CANARY_PWD_NEVER_SERIALIZE_99!',
      'CANARY_PWD_ATTR_88!',
      '4532 0151 1283 0366',
      'john.rao@okhdfcbank',
      '27ABCDE1234F1Z0',
      'SBIN0001234',
    ]) {
      expect(fullText).not.toContain(canary);
    }

    // Unicode emojis before PII remain completely intact (no split surrogate pairs).
    expect(sanitized.frames[0].textNodes[0].text).toContain('🚀🔥');
    expect(sanitized.frames[0].textNodes[0].text).toContain('[EMAIL_1]');
    expect(sanitized.frames[0].textNodes[0].text).toContain('[PHONE_1]');
    // Repeated email shares the exact same token.
    const emailField = sanitized.frames[0].fields.find(f => f.fieldId === 'f-email')!;
    expect(emailField.value).toBe('[EMAIL_1]');
    // Non-PII order number preserved.
    expect(sanitized.frames[0].textNodes[1].text).toContain('Order #849201');
    // Password masked semantically.
    const pwdField = sanitized.frames[0].fields.find(f => f.fieldId === 'f-pwd')!;
    expect(pwdField.isPassword).toBe(true);
    expect(pwdField.value).toBe('[PASSWORD_1]');
    expect(pwdField.attributes['data-value']).toBeUndefined();
    // Unsupported regions recorded explicitly.
    expect(sanitized.unsupportedRegions.some(u => u.reason === 'canvas')).toBe(true);
    expect(sanitized.unsupportedRegions.some(u => u.reason === 'cross_origin_iframe_unreadable')).toBe(true);
    // Redaction boxes carry consistent canonical tokens.
    expect(sanitized.redactionBoxes.some(b => b.token === '[EMAIL_1]')).toBe(true);
    expect(sanitized.redactionBoxes.some(b => b.token === '[PASSWORD_1]')).toBe(true);
  });

  it('fails closed when DOM mutates between capture start and end', () => {
    const privacy = new PrivacyLayer({ sessionId: 'dom-mut' });
    const frames = makeFrames();
    const raw = markRawObservation({
      sessionId: 'dom-mut',
      url: frames[0].url,
      title: 'Test',
      viewport: VIEWPORT,
      frames,
      domDigestBefore: 'aaaa1111',
      domDigestAfter: 'bbbb2222',
      capturedAt: new Date().toISOString(),
    });

    expect(() => privacy.sanitizeObservation(raw)).toThrow(PrivacyError);
    try {
      privacy.sanitizeObservation(raw);
    } catch (e) {
      expect((e as PrivacyError).code).toBe('DOM_MUTATED');
    }
    expect(privacy.audit.summary().blockedCount).toBeGreaterThanOrEqual(1);
  });
});
