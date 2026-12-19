import { describe, expect, it } from 'vitest';
import {
  computeDomDigest,
  markRawObservation,
  PrivacyError,
  PrivacyLayer,
} from '../index';
import { createSolidPng, encodePng, NodePngRedactor, paintRect } from '../testing/png-redactor';

describe('EgressGateway', () => {
  it('allows properly sanitized text and screenshots with zero canary leaks', async () => {
    const redactor = new NodePngRedactor();
    const privacy = new PrivacyLayer({ sessionId: 'egress-1', imageRedactor: redactor });
    const canaries = [
      'john.rao@example.com',
      '+919876543210',
      'ABCDE1234F',
      '2345 6789 0124',
      'CANARY_PWD_99!',
      'sk-proj-SYNTHETICCANARY9876543210abcdef',
    ];
    privacy.egress.setCanaries(canaries);

    const frames = [
      {
        frameId: 'main',
        url: 'https://portal.test/account',
        title: 'Account',
        captured: true,
        textNodes: [
          {
            nodeId: 't1',
            frameId: 'main',
            text: `Contact john.rao@example.com phone +919876543210 PAN ABCDE1234F Aadhaar 2345 6789 0124 Key sk-proj-SYNTHETICCANARY9876543210abcdef`,
            box: { x: 10, y: 10, width: 120, height: 20 },
          },
        ],
        fields: [
          {
            fieldId: 'pwd',
            frameId: 'main',
            semantics: { tag: 'input', type: 'password', name: 'password' },
            value: 'CANARY_PWD_99!',
            hasValue: true,
            box: { x: 10, y: 40, width: 120, height: 20 },
          },
        ],
      },
    ];
    const digest = computeDomDigest(frames);
    const raw = markRawObservation({
      sessionId: 'egress-1',
      url: 'https://portal.test/account',
      title: 'Account',
      viewport: { scrollX: 0, scrollY: 0, width: 200, height: 100, contentWidth: 200, contentHeight: 100, scale: 1 },
      frames,
      domDigestBefore: digest,
      domDigestAfter: digest,
      capturedAt: new Date().toISOString(),
    });

    const sanitizedObs = privacy.sanitizeObservation(raw);
    const img = createSolidPng(200, 100);
    paintRect(img, 10, 10, 120, 20, [220, 38, 38, 255]);
    const sanitizedShot = await privacy.sanitizeScreenshot(
      {
        base64: encodePng(img),
        mimeType: 'image/png',
        width: 200,
        height: 100,
        viewport: raw.viewport,
        domDigestBefore: digest,
        domDigestAfter: digest,
      },
      sanitizedObs.redactionBoxes,
    );

    const validated = privacy.egress.validateOutbound({
      system: 'You are a browser assistant.',
      messages: [
        { role: 'user', content: [{ type: 'text', text: sanitizedObs.text }] },
        {
          role: 'user',
          content: [
            { type: 'text', text: 'The following image shows a web page.' },
            { type: 'image', image: sanitizedShot.base64, mediaType: 'image/png' },
          ],
        },
      ],
    });

    const wire = JSON.stringify(validated.payload);
    for (const c of canaries) {
      expect(wire).not.toContain(c);
    }
    expect(wire).toContain('[EMAIL_1]');
    expect(wire).toContain('[PHONE_1]');
    expect(wire).toContain('[PAN_1]');
    expect(wire).toContain('[AADHAAR_1]');
    expect(wire).toContain('[API_KEY_1]');
    expect(wire).toContain('[PASSWORD_1]');
  });

  it('rejects raw observations, unsanitized screenshots, and residual PII without leaking values in errors', () => {
    const privacy = new PrivacyLayer({ sessionId: 'egress-2' });
    const raw = markRawObservation({
      sessionId: 'egress-2',
      url: 'https://x.test',
      title: 'x',
      viewport: { scrollX: 0, scrollY: 0, width: 100, height: 100, contentWidth: 100, contentHeight: 100, scale: 1 },
      frames: [],
      domDigestBefore: 'a',
      domDigestAfter: 'a',
      capturedAt: new Date().toISOString(),
    });

    expect(() =>
      privacy.egress.validateOutbound({
        messages: [{ role: 'user', content: 'ok' }],
        rawObservation: raw,
      }),
    ).toThrow(PrivacyError);

    // Unsanitized image blocked.
    const fakeRawShot = encodePng(createSolidPng(20, 20));
    expect(() =>
      privacy.egress.validateOutbound({
        messages: [{ role: 'user', content: [{ type: 'image', image: fakeRawShot, mediaType: 'image/png' }] }],
      }),
    ).toThrow(PrivacyError);

    // Residual PII blocked and error message does NOT contain the raw value.
    const secretEmail = 'leaked.canary@example.com';
    let caught: PrivacyError | undefined;
    try {
      privacy.egress.validateOutbound({
        messages: [{ role: 'tool', content: [{ type: 'tool-result', output: { type: 'text', value: `Hi ${secretEmail}` } }] }],
      });
    } catch (e) {
      caught = e as PrivacyError;
    }
    expect(caught).toBeInstanceOf(PrivacyError);
    expect(caught?.code).toBe('EGRESS_LEAK_DETECTED');
    expect(caught?.message).not.toContain(secretEmail);
  });

  it('blocks previously masked vault entities even if reformatted in later tool output', () => {
    const privacy = new PrivacyLayer({ sessionId: 'egress-3' });
    privacy.sanitizeText('Card: 4532 0151 1283 0366');

    expect(() =>
      privacy.egress.validateOutbound({
        messages: [{ role: 'user', content: 'reformatted 4532-0151-1283-0366 leaked' }],
      }),
    ).toThrow(PrivacyError);
  });
});
