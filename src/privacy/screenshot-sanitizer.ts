// DOM-grounded screenshot sanitizer.
// Maps DOM CSS bounding boxes into screenshot pixel coordinates (accounting for scroll, clip origin,
// browser zoom, and device pixel ratio), paints solid opaque rectangles (never blur), optionally
// renders canonical pseudonym tokens inside the masked regions, and fails closed on any error.
import type { PrivacyAudit } from './audit';
import { countEntitiesByType } from './audit';
import type { PrivacyPolicy } from './policy';
import type {
  BoundingBox,
  RawScreenshot,
  RedactionBox,
  SanitizedScreenshot,
  SanitizedScreenshotData,
  ViewportMetrics,
} from './types';
import { PrivacyError, SANITIZED_SCREENSHOT_SYMBOL } from './types';
import { fastDigest } from './validation';

/** Pixel-space rectangle ready for opaque painting. */
export interface PixelRedactionRect {
  x: number;
  y: number;
  width: number;
  height: number;
  label?: string;
  opaqueOnly?: boolean;
  token: string;
}

/**
 * Clean extension point for future visual/OCR/VLM PII detectors (canvas, images, PDFs).
 * Not wired to Screenpipe in M1.
 */
export interface VisualDetectorAdapter {
  readonly id: string;
  detectInImage(image: { base64: string; mimeType: string; width: number; height: number }): Promise<RedactionBox[]>;
}

/** Pluggable rasterizer backend (OffscreenCanvas in Chrome MV3 worker; pure PNG redactor in Node tests). */
export interface ImageRedactor {
  redact(
    base64: string,
    mimeType: 'image/png' | 'image/jpeg' | 'image/webp',
    rects: PixelRedactionRect[],
    expectedSize: { width: number; height: number },
  ): Promise<{ base64: string; width: number; height: number }>;
}

const PAD_CSS_PX = 2;
const MASK_FILL = '#111827';
const MASK_BORDER = '#f87171';
const MASK_TEXT = '#f9fafb';

/**
 * Maps DOM CSS bounding boxes (viewport-relative) into clamped screenshot pixel coordinates.
 * Fails closed if viewport or scale metrics are invalid when redaction boxes are present.
 */
export function mapDomBoxesToScreenshot(
  boxes: readonly RedactionBox[],
  viewport: ViewportMetrics,
  imageSize: { width: number; height: number },
  clip?: BoundingBox,
): PixelRedactionRect[] {
  if (!boxes.length) return [];

  if (!Number.isFinite(imageSize.width) || !Number.isFinite(imageSize.height) || imageSize.width <= 0 || imageSize.height <= 0) {
    throw new PrivacyError('COORDINATE_MAPPING_FAILED', 'Screenshot dimensions are invalid; blocking transmission.');
  }

  const originX = clip ? clip.x : (viewport.originX ?? viewport.scrollX);
  const originY = clip ? clip.y : (viewport.originY ?? viewport.scrollY);
  const cssWidth = clip ? clip.width : viewport.width;
  const derivedScale = cssWidth > 0 ? imageSize.width / cssWidth : viewport.scale;
  const scale = Number.isFinite(derivedScale) && derivedScale > 0 ? derivedScale : viewport.scale;

  if (!Number.isFinite(scale) || scale <= 0) {
    throw new PrivacyError('COORDINATE_MAPPING_FAILED', 'Screenshot scale/DPR is invalid; blocking transmission.');
  }

  const rects: PixelRedactionRect[] = [];
  for (const item of boxes) {
    const b = item.box;
    if (!Number.isFinite(b.x) || !Number.isFinite(b.y) || !Number.isFinite(b.width) || !Number.isFinite(b.height)) {
      throw new PrivacyError('COORDINATE_MAPPING_FAILED', 'A sensitive bounding box has non-finite coordinates.', [
        item.type,
      ]);
    }
    if (b.width <= 0 || b.height <= 0) continue;

    // Convert viewport CSS coords -> document CSS coords -> screenshot origin CSS coords -> pixels.
    const docX = b.x + viewport.scrollX;
    const docY = b.y + viewport.scrollY;
    const relX = docX - originX;
    const relY = docY - originY;

    const x0 = Math.floor((relX - PAD_CSS_PX) * scale);
    const y0 = Math.floor((relY - PAD_CSS_PX) * scale);
    const x1 = Math.ceil((relX + b.width + PAD_CSS_PX) * scale);
    const y1 = Math.ceil((relY + b.height + PAD_CSS_PX) * scale);

    // Clip against image bounds; skip elements completely outside the screenshot.
    const cx0 = Math.max(0, Math.min(imageSize.width, x0));
    const cy0 = Math.max(0, Math.min(imageSize.height, y0));
    const cx1 = Math.max(0, Math.min(imageSize.width, x1));
    const cy1 = Math.max(0, Math.min(imageSize.height, y1));

    const width = cx1 - cx0;
    const height = cy1 - cy0;
    if (width <= 0 || height <= 0) continue;

    const showLabel = item.showLabel && !item.opaqueOnly && width >= Math.round(36 * scale) && height >= Math.round(14 * scale);
    rects.push({
      x: cx0,
      y: cy0,
      width,
      height,
      label: showLabel ? item.token : undefined,
      opaqueOnly: item.opaqueOnly,
      token: item.token,
    });
  }

  return rects;
}

function base64ToBytes(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function blobToBase64(blob: Blob): Promise<string> {
  const bytes = new Uint8Array(await blob.arrayBuffer());
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

/**
 * Production MV3 service-worker redactor using OffscreenCanvas + createImageBitmap.
 * Paints solid opaque rectangles with optional canonical pseudonym text (never blur).
 */
export class OffscreenCanvasRedactor implements ImageRedactor {
  async redact(
    base64: string,
    mimeType: 'image/png' | 'image/jpeg' | 'image/webp',
    rects: PixelRedactionRect[],
    expectedSize: { width: number; height: number },
  ): Promise<{ base64: string; width: number; height: number }> {
    if (typeof OffscreenCanvas === 'undefined' || typeof createImageBitmap === 'undefined') {
      throw new PrivacyError(
        'SCREENSHOT_REDACTION_FAILED',
        'OffscreenCanvas is unavailable; cannot safely redact screenshot.',
      );
    }
    const bitmap = await createImageBitmap(new Blob([base64ToBytes(base64) as BlobPart], { type: mimeType }));
    try {
      if (bitmap.width !== expectedSize.width || bitmap.height !== expectedSize.height) {
        throw new PrivacyError(
          'SCREENSHOT_REDACTION_FAILED',
          'Decoded screenshot dimensions do not match reported metadata.',
        );
      }
      const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
      const ctx = canvas.getContext('2d');
      if (!ctx) {
        throw new PrivacyError('SCREENSHOT_REDACTION_FAILED', 'Could not acquire 2D canvas context for redaction.');
      }
      ctx.drawImage(bitmap, 0, 0);

      for (const rect of rects) {
        // Strictly opaque fill — never blur or semi-transparent overlay.
        ctx.globalAlpha = 1;
        ctx.fillStyle = MASK_FILL;
        ctx.fillRect(rect.x, rect.y, rect.width, rect.height);
        ctx.strokeStyle = MASK_BORDER;
        ctx.lineWidth = 1;
        ctx.strokeRect(rect.x + 0.5, rect.y + 0.5, Math.max(0, rect.width - 1), Math.max(0, rect.height - 1));

        if (rect.label) {
          const fontSize = Math.max(9, Math.min(13, Math.floor(rect.height * 0.62)));
          ctx.font = `bold ${fontSize}px monospace`;
          ctx.textBaseline = 'middle';
          ctx.textAlign = 'center';
          ctx.fillStyle = MASK_TEXT;
          ctx.save();
          ctx.beginPath();
          ctx.rect(rect.x + 2, rect.y + 1, Math.max(0, rect.width - 4), Math.max(0, rect.height - 2));
          ctx.clip();
          ctx.fillText(rect.label, rect.x + rect.width / 2, rect.y + rect.height / 2);
          ctx.restore();
        }
      }

      const outBlob = await canvas.convertToBlob({ type: mimeType });
      return {
        base64: await blobToBase64(outBlob),
        width: bitmap.width,
        height: bitmap.height,
      };
    } finally {
      bitmap.close();
    }
  }
}

export class ScreenshotSanitizer {
  readonly #redactor: ImageRedactor;
  readonly #visualAdapters: VisualDetectorAdapter[];

  constructor(
    private readonly sessionId: string,
    private readonly policy: PrivacyPolicy,
    private readonly audit: PrivacyAudit,
    options: { redactor?: ImageRedactor; visualAdapters?: VisualDetectorAdapter[] } = {},
  ) {
    this.#redactor = options.redactor ?? new OffscreenCanvasRedactor();
    this.#visualAdapters = [...(options.visualAdapters ?? [])];
  }

  /**
   * Produces a branded SanitizedScreenshot. Never returns the raw screenshot on error.
   */
  async sanitize(raw: RawScreenshot, domBoxes: readonly RedactionBox[]): Promise<SanitizedScreenshot> {
    const startMs = Date.now();
    try {
      if (!raw.base64) {
        throw new PrivacyError('SCREENSHOT_REDACTION_FAILED', 'Screenshot payload is empty.');
      }

      // Check for DOM mutation between observation and screenshot capture.
      if (raw.domDigestAfter !== undefined && raw.domDigestBefore !== raw.domDigestAfter) {
        this.audit.record({
          sessionId: this.sessionId,
          event: 'sanitization_blocked',
          countsByType: {},
          blocked: true,
          errorCode: 'DOM_MUTATED',
          reason: 'DOM mutated before screenshot redaction; blocked.',
          mutationDetected: true,
          durationMs: Date.now() - startMs,
        });
        throw new PrivacyError('DOM_MUTATED', 'DOM changed between observation and screenshot capture.');
      }

      // Merge optional future visual detector boxes.
      const allBoxes: RedactionBox[] = [...domBoxes];
      for (const adapter of this.#visualAdapters) {
        const visual = await adapter.detectInImage({
          base64: raw.base64,
          mimeType: raw.mimeType,
          width: raw.width,
          height: raw.height,
        });
        allBoxes.push(...visual);
      }

      const rects = mapDomBoxesToScreenshot(
        allBoxes,
        raw.viewport,
        { width: raw.width, height: raw.height },
        raw.clip,
      );

      let finalBase64 = raw.base64;
      let outWidth = raw.width;
      let outHeight = raw.height;

      if (rects.length > 0) {
        const redacted = await this.#redactor.redact(raw.base64, raw.mimeType, rects, {
          width: raw.width,
          height: raw.height,
        });
        if (redacted.width !== raw.width || redacted.height !== raw.height) {
          throw new PrivacyError(
            'SCREENSHOT_REDACTION_FAILED',
            'Redacted screenshot dimensions differ from captured screenshot.',
          );
        }
        finalBase64 = redacted.base64;
        outWidth = redacted.width;
        outHeight = redacted.height;
      }

      const scale = raw.clip
        ? raw.width / Math.max(1, raw.clip.width)
        : raw.width / Math.max(1, raw.viewport.width);
      const tokens = [...new Set(rects.map(r => r.token))];
      const integrityHash = fastDigest(`${this.sessionId}:${outWidth}x${outHeight}:${finalBase64}`);

      this.audit.record({
        sessionId: this.sessionId,
        event: 'screenshot_sanitized',
        countsByType: countEntitiesByType(allBoxes.map(b => b.type)),
        blocked: false,
        redactedBoxCount: rects.length,
        durationMs: Date.now() - startMs,
      });

      const data: SanitizedScreenshotData = {
        base64: finalBase64,
        mimeType: raw.mimeType,
        width: outWidth,
        height: outHeight,
        scale: Number.isFinite(scale) && scale > 0 ? scale : raw.viewport.scale,
        redactedCount: rects.length,
        tokens,
        integrityHash,
        sanitizedAt: new Date().toISOString(),
      };

      return Object.defineProperty(data, SANITIZED_SCREENSHOT_SYMBOL, {
        value: true,
        enumerable: false,
        configurable: false,
        writable: false,
      }) as SanitizedScreenshot;
    } catch (err) {
      if (err instanceof PrivacyError) {
        if (this.policy.blockOnScreenshotUncertainty) throw err;
        throw err;
      }
      this.audit.record({
        sessionId: this.sessionId,
        event: 'sanitization_blocked',
        countsByType: {},
        blocked: true,
        errorCode: 'SCREENSHOT_REDACTION_FAILED',
        reason: 'Screenshot redaction threw unexpectedly; image blocked.',
        durationMs: Date.now() - startMs,
      });
      throw new PrivacyError(
        'SCREENSHOT_REDACTION_FAILED',
        'Screenshot redaction failed; refusing to transmit the unsanitized image.',
      );
    }
  }
}
