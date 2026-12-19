// DOM-grounded observation sanitizer.
// Handles text nodes, input/textarea values, password semantic-only masking, contenteditable
// elements, sensitive attributes, URLs/titles, UTF-16 offsets, mutation detection, and
// geometry extraction for consistent DOM + screenshot redaction.
import { countEntitiesByType } from './audit';
import type { PrivacyAudit } from './audit';
import type { DetectionFusion, FieldSemanticAnalyzer } from './detector';
import type { PrivacyPolicy } from './policy';
import type {
  BoundingBox,
  DetectedEntity,
  RawElementField,
  RawObservation,
  RedactionBox,
  SanitizedField,
  SanitizedFrameObservation,
  SanitizedObservation,
  SanitizedObservationData,
  SanitizedTextNode,
  UnsupportedRegion,
} from './types';
import { PrivacyError, SANITIZED_OBSERVATION_SYMBOL } from './types';
import { fastDigest, snapUtf16Span } from './validation';
import type { PseudonymVault } from './vault';

const SENSITIVE_ATTRS = new Set(['value', 'title', 'aria-label', 'placeholder', 'alt', 'href', 'data-value']);

function applyOffsetReplacements(
  text: string,
  replacements: Array<{ start: number; end: number; token: string }>,
): string {
  if (!replacements.length) return text;
  // Replace from the end of the string backward so earlier UTF-16 indices stay valid.
  const ordered = [...replacements].sort((a, b) => b.start - a.start || b.end - a.end);
  let out = text;
  for (const r of ordered) {
    const { start, end } = snapUtf16Span(out, r.start, r.end);
    out = out.slice(0, start) + r.token + out.slice(end);
  }
  return out;
}

function toViewportBox(box: BoundingBox, frameOffset?: { x: number; y: number }): BoundingBox {
  const ox = frameOffset?.x ?? 0;
  const oy = frameOffset?.y ?? 0;
  return {
    x: box.x + ox,
    y: box.y + oy,
    width: box.width,
    height: box.height,
  };
}

function isBoxVisible(box: BoundingBox | undefined): box is BoundingBox {
  return !!box && Number.isFinite(box.x) && Number.isFinite(box.y) && box.width > 0 && box.height > 0;
}

export class DomSanitizer {
  #nextEntityId = 1;

  constructor(
    private readonly fusion: DetectionFusion,
    private readonly semanticAnalyzer: FieldSemanticAnalyzer,
    private readonly vault: PseudonymVault,
    private readonly policy: PrivacyPolicy,
    private readonly audit: PrivacyAudit,
  ) {}

  /** Sanitizes plain text (URLs, titles, attributes, tool outputs, errors) using the session vault. */
  sanitizeText(
    text: string,
    context?: { nearbyText?: string; frameId?: string; nodeId?: string; fieldId?: string; attributeName?: string },
  ): { text: string; entities: DetectedEntity[]; tokens: string[] } {
    if (!text) return { text, entities: [], tokens: [] };
    const spans = this.fusion.detect(text, { nearbyText: context?.nearbyText });
    if (!spans.length) return { text, entities: [], tokens: [] };

    const replacements: Array<{ start: number; end: number; token: string }> = [];
    const entities: DetectedEntity[] = [];
    const tokens: string[] = [];

    for (const span of spans) {
      const action = this.policy.actions[span.type];
      if (action === 'block') {
        throw new PrivacyError(
          'POLICY_BLOCKED',
          `Detected blocked entity type ${span.type} in page content.`,
          [span.type],
        );
      }
      const token =
        action === 'mask'
          ? this.vault.tokenizeSemanticField('SECRET_FIELD', `${context?.frameId ?? 'global'}:${context?.nodeId ?? context?.fieldId ?? span.start}`)
          : this.vault.tokenize(span.type, span.rawValue, span.normalizedValue);
      replacements.push({ start: span.start, end: span.end, token });
      tokens.push(token);
      entities.push({
        id: `e${this.#nextEntityId++}`,
        type: span.type,
        source: span.source,
        confidence: span.confidence,
        token,
        frameId: context?.frameId,
        nodeId: context?.nodeId,
        fieldId: context?.fieldId,
        attributeName: context?.attributeName,
        start: span.start,
        end: span.end,
        reason: span.reason,
      });
    }

    return {
      text: applyOffsetReplacements(text, replacements),
      entities,
      tokens,
    };
  }

  /**
   * Sanitizes a raw DOM observation into a branded SanitizedObservation.
   * Fails closed if DOM mutation is detected between start and end of capture.
   */
  sanitizeObservation(raw: RawObservation): SanitizedObservation {
    const startMs = Date.now();
    try {
      // Fail closed on mid-capture DOM mutation so text and geometry never disagree.
      if (!raw.domDigestBefore || !raw.domDigestAfter || raw.domDigestBefore !== raw.domDigestAfter) {
        this.audit.record({
          sessionId: this.vault.sessionId,
          event: 'sanitization_blocked',
          countsByType: {},
          blocked: true,
          errorCode: 'DOM_MUTATED',
          reason: 'DOM digest changed during capture; re-capture required.',
          mutationDetected: true,
          durationMs: Date.now() - startMs,
        });
        throw new PrivacyError(
          'DOM_MUTATED',
          'The page DOM changed while collecting the observation. Re-capture before transmitting.',
        );
      }

      const entities: DetectedEntity[] = [];
      const redactionBoxes: RedactionBox[] = [];
      const unsupportedRegions: UnsupportedRegion[] = [];
      const sanitizedFrames: SanitizedFrameObservation[] = [];

      const safeUrl = this.policy.sanitizeUrlsAndTitles ? this.sanitizeUrl(raw.url) : raw.url;
      const safeTitleRes = this.policy.sanitizeUrlsAndTitles
        ? this.sanitizeText(raw.title, { attributeName: 'title' })
        : { text: raw.title, entities: [], tokens: [] };
      entities.push(...safeTitleRes.entities);

      const outlineParts: string[] = [`${safeTitleRes.text || '(untitled)'} · ${safeUrl}`];

      for (const frame of raw.frames) {
        const frameUnsupported: UnsupportedRegion[] = [...(frame.unsupportedRegions ?? [])];
        if (!frame.captured) {
          frameUnsupported.push({
            reason: frame.isCrossOrigin ? 'cross_origin_iframe_unreadable' : 'unreadable_field',
            frameId: frame.frameId,
            description: frame.skipReason ?? 'Frame content could not be captured locally.',
          });
          unsupportedRegions.push(...frameUnsupported);
          sanitizedFrames.push({
            frameId: frame.frameId,
            url: this.policy.sanitizeUrlsAndTitles ? this.sanitizeUrl(frame.url) : frame.url,
            title: frame.title ? this.sanitizeText(frame.title).text : undefined,
            captured: false,
            skipReason: frame.skipReason,
            textNodes: [],
            fields: [],
            unsupportedRegions: frameUnsupported,
          });
          continue;
        }

        const sanitizedTextNodes: SanitizedTextNode[] = [];
        for (const node of frame.textNodes) {
          const res = this.sanitizeText(node.text, {
            frameId: frame.frameId,
            nodeId: node.nodeId,
          });
          sanitizedTextNodes.push({
            nodeId: node.nodeId,
            frameId: frame.frameId,
            text: res.text,
            replacedCount: res.entities.length,
            tokens: res.tokens,
          });
          for (const ent of res.entities) {
            ent.box = node.box;
            ent.frameOffset = node.frameOffset;
            entities.push(ent);
          }
          if (res.tokens.length && isBoxVisible(node.box)) {
            const box = toViewportBox(node.box, node.frameOffset);
            redactionBoxes.push({
              token: res.tokens.length === 1 ? res.tokens[0] : res.tokens[0],
              type: res.entities[0].type,
              box,
              showLabel: true,
            });
          }
          if (res.text.trim()) outlineParts.push(res.text);
        }

        const sanitizedFields: SanitizedField[] = [];
        for (const field of frame.fields) {
          const result = this.#sanitizeField(field);
          sanitizedFields.push(result.field);
          entities.push(...result.entities);
          redactionBoxes.push(...result.redactionBoxes);
          const labelPart = result.field.label ? ` "${result.field.label}"` : '';
          const valuePart = result.field.value !== undefined ? `: ${result.field.value}` : '';
          outlineParts.push(`[${result.field.tag}${labelPart}${valuePart}]`);
        }

        // Record unsupported regions and mark their boxes as opaque-only redactions if geometry is present.
        for (const u of frameUnsupported) {
          if (isBoxVisible(u.box)) {
            redactionBoxes.push({
              token: '[REDACTED]',
              type: 'SECRET_FIELD',
              box: u.box,
              showLabel: false,
              opaqueOnly: true,
            });
          }
        }
        unsupportedRegions.push(...frameUnsupported);

        sanitizedFrames.push({
          frameId: frame.frameId,
          url: this.policy.sanitizeUrlsAndTitles ? this.sanitizeUrl(frame.url) : frame.url,
          title: frame.title ? this.sanitizeText(frame.title).text : undefined,
          captured: true,
          textNodes: sanitizedTextNodes,
          fields: sanitizedFields,
          unsupportedRegions: frameUnsupported,
        });
      }

      // If caller also supplied a raw outline snapshot text, sanitize it separately and append.
      const combinedText = raw.rawOutlineText
        ? this.sanitizeText(raw.rawOutlineText).text
        : outlineParts.join('\n');

      const countsByType = countEntitiesByType(entities.map(e => e.type));
      this.audit.record({
        sessionId: this.vault.sessionId,
        event: 'observation_sanitized',
        countsByType,
        blocked: false,
        unsupportedCount: unsupportedRegions.length,
        mutationDetected: false,
        redactedBoxCount: redactionBoxes.length,
        durationMs: Date.now() - startMs,
      });

      const data: SanitizedObservationData = {
        sessionId: this.vault.sessionId,
        tabId: raw.tabId,
        url: safeUrl,
        title: safeTitleRes.text,
        viewport: { ...raw.viewport },
        frames: sanitizedFrames,
        text: combinedText,
        entities,
        redactionBoxes,
        unsupportedRegions,
        domDigest: raw.domDigestAfter,
        sanitizedAt: new Date().toISOString(),
      };

      return Object.defineProperty(data, SANITIZED_OBSERVATION_SYMBOL, {
        value: true,
        enumerable: false,
        configurable: false,
        writable: false,
      }) as SanitizedObservation;
    } catch (err) {
      if (err instanceof PrivacyError) throw err;
      this.audit.record({
        sessionId: this.vault.sessionId,
        event: 'sanitization_blocked',
        countsByType: {},
        blocked: true,
        errorCode: 'SANITIZATION_FAILED',
        reason: 'Unexpected error during DOM sanitization.',
        durationMs: Date.now() - startMs,
      });
      throw new PrivacyError('SANITIZATION_FAILED', 'DOM sanitization failed; transmission blocked.');
    }
  }

  #sanitizeField(field: RawElementField): {
    field: SanitizedField;
    entities: DetectedEntity[];
    redactionBoxes: RedactionBox[];
  } {
    const sem = this.semanticAnalyzer.analyze(field.semantics);
    const entities: DetectedEntity[] = [];
    const redactionBoxes: RedactionBox[] = [];
    const tokens: string[] = [];

    // Sanitize safe metadata attributes (never reading raw password value).
    const safeAttrs: Record<string, string> = {};
    if (field.attributes) {
      for (const [key, val] of Object.entries(field.attributes)) {
        const lower = key.toLowerCase();
        // NEVER copy password value attributes.
        if (sem.isPassword && (lower === 'value' || lower === 'data-value')) continue;
        if (SENSITIVE_ATTRS.has(lower) || lower.startsWith('data-')) {
          const attrRes = this.sanitizeText(val, {
            frameId: field.frameId,
            fieldId: field.fieldId,
            attributeName: lower,
          });
          safeAttrs[key] = attrRes.text;
          entities.push(...attrRes.entities);
          tokens.push(...attrRes.tokens);
        } else {
          safeAttrs[key] = val;
        }
      }
    }

    const rawLabel = field.semantics.labels?.[0] ?? field.semantics.ariaLabel ?? field.semantics.placeholder;
    const safeLabel = rawLabel ? this.sanitizeText(rawLabel, { frameId: field.frameId, fieldId: field.fieldId }).text : undefined;

    // PASSWORD SECURITY INVARIANT:
    // Mask purely from field semantics. Never pass field.value to regexes or the vault.
    if (sem.isPassword) {
      const token = this.vault.tokenizeSemanticField('PASSWORD', `${field.frameId}:${field.fieldId}`);
      tokens.push(token);
      entities.push({
        id: `e${this.#nextEntityId++}`,
        type: 'PASSWORD',
        source: 'semantic',
        confidence: 1,
        token,
        frameId: field.frameId,
        fieldId: field.fieldId,
        box: field.box,
        frameOffset: field.frameOffset,
        reason: sem.reasons.join('; '),
        semanticOnly: true,
      });
      if (isBoxVisible(field.box)) {
        redactionBoxes.push({
          token,
          type: 'PASSWORD',
          box: toViewportBox(field.box, field.frameOffset),
          showLabel: true,
        });
      }
      return {
        field: {
          fieldId: field.fieldId,
          frameId: field.frameId,
          tag: sem.tag,
          name: field.semantics.name,
          id: field.semantics.id,
          label: safeLabel,
          isPassword: true,
          isSensitive: true,
          value: field.hasValue === false ? '' : token,
          attributes: safeAttrs,
          tokens,
        },
        entities,
        redactionBoxes,
      };
    }

    // Non-password fields: inspect value locally (inputs, textareas, contenteditable).
    let safeValue: string | undefined;
    if (field.value !== undefined) {
      const valueRes = this.sanitizeText(field.value, {
        nearbyText: [
          field.semantics.name,
          field.semantics.id,
          ...(field.semantics.labels ?? []),
          field.semantics.ariaLabel,
          field.semantics.placeholder,
          field.semantics.nearbyText,
        ]
          .filter(Boolean)
          .join(' '),
        frameId: field.frameId,
        fieldId: field.fieldId,
        attributeName: 'value',
      });
      safeValue = valueRes.text;
      for (const ent of valueRes.entities) {
        ent.box = field.box;
        ent.frameOffset = field.frameOffset;
        entities.push(ent);
        tokens.push(ent.token);
      }

      // If semantics strongly indicate a secret field (CVV/OTP/API key) and value is non-empty
      // yet rule detector didn't fire, mask semantically (fail closed).
      if (sem.isSecretField && field.value.trim().length > 0 && valueRes.entities.length === 0) {
        const secretType = sem.inferredType === 'SECRET_FIELD' ? 'SECRET_FIELD' : 'SECRET_FIELD';
        const token = this.vault.tokenizeSemanticField(secretType, `${field.frameId}:${field.fieldId}`);
        safeValue = token;
        tokens.push(token);
        entities.push({
          id: `e${this.#nextEntityId++}`,
          type: sem.inferredType ?? 'SECRET_FIELD',
          source: 'semantic',
          confidence: sem.confidence,
          token,
          frameId: field.frameId,
          fieldId: field.fieldId,
          box: field.box,
          frameOffset: field.frameOffset,
          reason: sem.reasons.join('; '),
          semanticOnly: true,
        });
      }

      if (tokens.length > 0 && isBoxVisible(field.box)) {
        const primaryType = entities[0]?.type ?? sem.inferredType ?? 'SECRET_FIELD';
        redactionBoxes.push({
          token: tokens[0],
          type: primaryType,
          box: toViewportBox(field.box, field.frameOffset),
          showLabel: true,
        });
      }
    }

    return {
      field: {
        fieldId: field.fieldId,
        frameId: field.frameId,
        tag: sem.tag,
        name: field.semantics.name,
        id: field.semantics.id,
        label: safeLabel,
        isPassword: false,
        isSensitive: sem.isSensitive || entities.length > 0,
        value: safeValue,
        attributes: safeAttrs,
        tokens,
      },
      entities,
      redactionBoxes,
    };
  }

  /** Sanitizes PII embedded inside URLs (paths, query strings, fragments) while preserving origin/structure. */
  sanitizeUrl(url: string): string {
    if (!url) return url;
    try {
      const parsed = new URL(url);
      // Redact userinfo in URLs (https://user:pass@host).
      if (parsed.username || parsed.password) {
        const token = this.vault.tokenizeSemanticField('SECRET_FIELD', `url-auth:${parsed.host}`);
        parsed.username = token;
        parsed.password = '';
      }
      // Sanitize query parameter values.
      for (const [k, v] of [...parsed.searchParams.entries()]) {
        if (/^(token|key|api_?key|secret|password|passwd|auth|code|otp|email|phone|pan|aadhaar|card)$/i.test(k)) {
          parsed.searchParams.set(k, this.vault.tokenize('CREDENTIAL', v));
        } else {
          const res = this.sanitizeText(v, { nearbyText: k, attributeName: `url.param.${k}` });
          if (res.entities.length > 0) parsed.searchParams.set(k, res.text);
        }
      }
      // Sanitize pathname & hash.
      if (parsed.pathname.length > 1) {
        const pathRes = this.sanitizeText(decodeURIComponentSafe(parsed.pathname), { attributeName: 'url.path' });
        if (pathRes.entities.length > 0) parsed.pathname = pathRes.text;
      }
      if (parsed.hash.length > 1) {
        const hashRes = this.sanitizeText(decodeURIComponentSafe(parsed.hash.slice(1)), { attributeName: 'url.hash' });
        if (hashRes.entities.length > 0) parsed.hash = `#${hashRes.text}`;
      }
      return parsed.toString();
    } catch {
      return this.sanitizeText(url, { attributeName: 'url' }).text;
    }
  }
}

function decodeURIComponentSafe(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** Computes a deterministic DOM digest from frame text/field layout keys (excluding raw password values). */
export function computeDomDigest(
  frames: Array<{
    frameId: string;
    url: string;
    textNodes: Array<{ nodeId: string; text: string; box?: BoundingBox }>;
    fields: Array<{ fieldId: string; semantics: { type?: string }; value?: string; hasValue?: boolean; box?: BoundingBox }>;
  }>,
): string {
  const parts: string[] = [];
  for (const f of frames) {
    parts.push(`F:${f.frameId}:${f.url}`);
    for (const t of f.textNodes) {
      parts.push(`T:${t.nodeId}:${t.text.length}:${fastDigest(t.text)}:${t.box ? `${t.box.x},${t.box.y},${t.box.width},${t.box.height}` : ''}`);
    }
    for (const el of f.fields) {
      const isPwd = el.semantics.type?.toLowerCase() === 'password';
      const valDigest = isPwd ? `pwd:${el.hasValue ? '1' : '0'}` : fastDigest(el.value ?? '');
      parts.push(`E:${el.fieldId}:${valDigest}:${el.box ? `${el.box.x},${el.box.y},${el.box.width},${el.box.height}` : ''}`);
    }
  }
  return fastDigest(parts.join('|'));
}
