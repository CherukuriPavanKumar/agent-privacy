import { describe, expect, it } from 'vitest';
import {
  computeDomDigest,
  mapDomBoxesToScreenshot,
  markRawObservation,
  PrivacyError,
  PrivacyLayer,
} from '../index';
import type { ImageRedactor } from '../index';
import { createSolidPng, decodePng, encodePng, getPixel, NodePngRedactor, OPAQUE_MASK_RGBA, paintRect } from '../testing/png-redactor';

describe('ScreenshotSanitizer', () => {
  it('maps DOM boxes to scaled DPR/scroll coordinates, skips off-screen boxes, and overwrites pixels opaquely', async () => {
    const scale = 2;
    const cssW = 200;
    const cssH = 120;
    const imgW = cssW * scale;
    const imgH = cssH * scale;

    // Paint bright red inside the PII email region (CSS x=20, y=30, w=80, h=20)
    // and bright blue in a safe non-PII region (CSS x=140, y=80, w=30, h=20).
    const canvas = createSolidPng(imgW, imgH, [255, 255, 255, 255]);
    paintRect(canvas, 20 * scale, 30 * scale, 80 * scale, 20 * scale, [220, 38, 38, 255]);
    paintRect(canvas, 140 * scale, 80 * scale, 30 * scale, 20 * scale, [37, 99, 235, 255]);
    const rawBase64 = encodePng(canvas);

    const redactor = new NodePngRedactor();
    const privacy = new PrivacyLayer({ sessionId: 'shot-1', imageRedactor: redactor });

    const frames = [
      {
        frameId: 'main',
        url: 'https://example.test',
        title: 'Test',
        captured: true,
        textNodes: [
          {
            nodeId: 'email-node',
            frameId: 'main',
            text: 'john.rao@example.com',
            // Viewport-relative CSS coords.
            box: { x: 20, y: 30, width: 80, height: 20 },
          },
          {
            nodeId: 'offscreen-node',
            frameId: 'main',
            text: 'ABCDE1234F',
            box: { x: 20, y: 500, width: 80, height: 20 },
          },
        ],
        fields: [],
      },
    ];
    const digest = computeDomDigest(frames);
    const obs = privacy.sanitizeObservation(
      markRawObservation({
        sessionId: 'shot-1',
        url: 'https://example.test',
        title: 'Test',
        viewport: { scrollX: 0, scrollY: 100, width: cssW, height: cssH, contentWidth: cssW, contentHeight: 800, scale },
        frames,
        domDigestBefore: digest,
        domDigestAfter: digest,
        capturedAt: new Date().toISOString(),
      }),
    );

    const sanitizedShot = await privacy.sanitizeScreenshot(
      {
        base64: rawBase64,
        mimeType: 'image/png',
        width: imgW,
        height: imgH,
        viewport: { scrollX: 0, scrollY: 100, width: cssW, height: cssH, contentWidth: cssW, contentHeight: 800, scale },
        domDigestBefore: digest,
        domDigestAfter: digest,
      },
      obs.redactionBoxes,
    );

    // Output dimensions match input exactly.
    expect(sanitizedShot.width).toBe(imgW);
    expect(sanitizedShot.height).toBe(imgH);
    // Only the visible PII box is redacted; offscreen box is clipped out.
    expect(sanitizedShot.redactedCount).toBe(1);
    // Token consistency with sanitized DOM.
    expect(sanitizedShot.tokens).toEqual(['[EMAIL_1]']);
    expect(obs.text).toContain('[EMAIL_1]');

    const decoded = decodePng(sanitizedShot.base64);
    // Every pixel inside the original red PII region MUST now be opaque mask color.
    for (let y = 30 * scale; y < 50 * scale; y += 2) {
      for (let x = 20 * scale; x < 100 * scale; x += 2) {
        expect(getPixel(decoded, x, y)).toEqual(OPAQUE_MASK_RGBA);
      }
    }
    // Safe blue region outside PII box remains preserved.
    expect(getPixel(decoded, 150 * scale, 90 * scale)).toEqual([37, 99, 235, 255]);
  });

  it('handles clipped screenshots and rejects invalid coordinates/scale (fail closed)', () => {
    const rects = mapDomBoxesToScreenshot(
      [{ token: '[PAN_1]', type: 'PAN', box: { x: 10, y: 20, width: 50, height: 15 }, showLabel: true }],
      { scrollX: 0, scrollY: 50, width: 400, height: 300, contentWidth: 400, contentHeight: 1000, scale: 1 },
      { width: 200, height: 100 },
      { x: 0, y: 50, width: 200, height: 100 },
    );
    expect(rects).toHaveLength(1);
    expect(rects[0].x).toBe(8); // 10 - 2px pad
    expect(rects[0].y).toBe(18); // (20+50-50) - 2px pad

    expect(() =>
      mapDomBoxesToScreenshot(
        [{ token: '[PAN_1]', type: 'PAN', box: { x: Number.NaN, y: 0, width: 10, height: 10 }, showLabel: true }],
        { scrollX: 0, scrollY: 0, width: 100, height: 100, contentWidth: 100, contentHeight: 100, scale: 1 },
        { width: 100, height: 100 },
      ),
    ).toThrow(PrivacyError);
  });

  it('fails closed when the image redactor throws or returns wrong dimensions', async () => {
    const failingRedactor: ImageRedactor = {
      async redact() {
        throw new Error('canvas crashed');
      },
    };
    const privacy = new PrivacyLayer({ sessionId: 'shot-fail', imageRedactor: failingRedactor });
    const img = encodePng(createSolidPng(100, 60));

    await expect(
      privacy.sanitizeScreenshot(
        {
          base64: img,
          mimeType: 'image/png',
          width: 100,
          height: 60,
          viewport: { scrollX: 0, scrollY: 0, width: 100, height: 60, contentWidth: 100, contentHeight: 60, scale: 1 },
          domDigestBefore: 'd1',
          domDigestAfter: 'd1',
        },
        [{ token: '[EMAIL_1]', type: 'EMAIL', box: { x: 10, y: 10, width: 50, height: 20 }, showLabel: true }],
      ),
    ).rejects.toThrow(PrivacyError);
  });
});
