// PrivacyLayer orchestrator and central fail-closed EgressGateway.
// Every outbound model-bound request passes through EgressGateway.validateOutbound()
// before reaching src/llm/stream.ts.
import { countEntitiesByType, PrivacyAudit } from './audit';
import { DetectionFusion, FieldSemanticAnalyzer, RuleBasedDetector } from './detector';
import type { DetectorAdapter, PiiDetector } from './detector';
import { DomSanitizer } from './dom-sanitizer';
import { createPrivacyPolicy, DEFAULT_PRIVACY_POLICY } from './policy';
import type { PrivacyPolicy } from './policy';
import { ScreenshotSanitizer } from './screenshot-sanitizer';
import type { ImageRedactor, VisualDetectorAdapter } from './screenshot-sanitizer';
import type {
  ModelBoundPayload,
  RawObservation,
  RawScreenshot,
  RedactionBox,
  SanitizedObservation,
  SanitizedScreenshot,
} from './types';
import { isRawObservation, MODEL_BOUND_SYMBOL, PrivacyError } from './types';
import { fastDigest } from './validation';
import { PseudonymVault } from './vault';

export interface PrivacyLayerOptions {
  sessionId?: string;
  policy?: Partial<Omit<PrivacyPolicy, 'allowPasswordValueRead' | 'failClosed'>>;
  detectors?: PiiDetector[];
  adapters?: DetectorAdapter[];
  visualAdapters?: VisualDetectorAdapter[];
  imageRedactor?: ImageRedactor;
  audit?: PrivacyAudit;
}

export interface OutboundMessageLike {
  role: string;
  content: unknown;
}

export interface OutboundModelRequest {
  system?: string;
  messages: OutboundMessageLike[];
  /** Optional raw observation accidentally passed by caller — rejected fail-closed. */
  rawObservation?: unknown;
}

/**
 * Registers sanitized image base64 hashes per gateway so EgressGateway can verify
 * that outbound screenshots actually passed through ScreenshotSanitizer.
 */
function imageDigest(base64: string): string {
  return fastDigest(`${base64.length}:${base64}`);
}

export class EgressGateway {
  readonly #approvedImageDigests = new Set<string>();
  #canaryValues: string[] = [];

  constructor(
    private readonly vault: PseudonymVault,
    private readonly fusion: DetectionFusion,
    private readonly policy: PrivacyPolicy,
    private readonly audit: PrivacyAudit,
  ) {}

  /** Records a sanitized screenshot digest as approved for outbound transmission. */
  approveScreenshot(shot: SanitizedScreenshot): void {
    this.#approvedImageDigests.add(imageDigest(shot.base64));
    // Also bound memory for long sessions.
    if (this.#approvedImageDigests.size > 64) {
      const oldest = this.#approvedImageDigests.values().next().value;
      if (oldest) this.#approvedImageDigests.delete(oldest);
    }
  }

  /** Registers synthetic canary strings (used in tests/audits to verify zero leakage). */
  setCanaries(canaries: readonly string[]): void {
    this.#canaryValues = canaries.filter(c => c.length >= 4);
  }

  clear(): void {
    this.#approvedImageDigests.clear();
  }

  /**
   * Validates an outbound model request before it can reach any external LLM provider.
   * Rejects raw observations, unredacted PII leaks, canary values, and unsanitized screenshots.
   * Never returns or embeds raw sensitive values in errors or audit records.
   */
  validateOutbound<T extends OutboundModelRequest>(request: T): ModelBoundPayload<T> {
    if (!request || typeof request !== 'object') {
      this.#block('SANITIZATION_FAILED', 'Invalid outbound request object.');
    }
    if (isRawObservation(request) || isRawObservation(request.rawObservation)) {
      this.#block('RAW_OBSERVATION_BLOCKED', 'Refusing to send a raw browser observation to the remote model.');
    }

    const textsToCheck: string[] = [];
    if (typeof request.system === 'string' && request.system) {
      textsToCheck.push(request.system);
    }

    let approvedImages = 0;
    for (const msg of request.messages ?? []) {
      if (isRawObservation(msg)) {
        this.#block('RAW_OBSERVATION_BLOCKED', 'Refusing to send a raw observation message to the remote model.');
      }
      if (typeof msg.content === 'string') {
        if (msg.content) textsToCheck.push(msg.content);
        continue;
      }
      if (!Array.isArray(msg.content)) continue;
      for (const part of msg.content as Array<Record<string, unknown>>) {
        if (!part || typeof part !== 'object') continue;
        if (isRawObservation(part)) {
          this.#block('RAW_OBSERVATION_BLOCKED', 'Refusing to send a raw observation part to the remote model.');
        }
        if (part.type === 'text' && typeof part.text === 'string') {
          textsToCheck.push(part.text);
        } else if (part.type === 'tool-result') {
          const out = part.output as { type?: string; value?: unknown } | undefined;
          if (out && typeof out.value === 'string') {
            textsToCheck.push(out.value);
          } else if (typeof part.text === 'string') {
            textsToCheck.push(part.text);
          }
        } else if (part.type === 'image' || (part.type === 'file' && typeof part.mediaType === 'string' && part.mediaType.startsWith('image/'))) {
          const rawData =
            typeof part.image === 'string'
              ? part.image
              : typeof part.data === 'string'
                ? part.data
                : part.data && typeof part.data === 'object' && typeof (part.data as { data?: unknown }).data === 'string'
                  ? (part.data as { data: string }).data
                  : '';
          if (this.policy.requireSanitizedScreenshots && rawData) {
            if (!this.#approvedImageDigests.has(imageDigest(rawData))) {
              this.#block(
                'UNSANITIZED_SCREENSHOT_BLOCKED',
                'Refusing to send an image that has not been verified by ScreenshotSanitizer.',
              );
            }
            approvedImages++;
          }
        }
      }
    }

    // Check every outbound text segment for vault raw values, residual PII patterns, and test canaries.
    let residualCount = 0;
    for (const text of textsToCheck) {
      if (this.vault.containsRawValue(text)) {
        this.#block('EGRESS_LEAK_DETECTED', 'Blocked outbound payload: contains a previously masked entity.');
      }
      for (const canary of this.#canaryValues) {
        if (text.includes(canary)) {
          this.#block('EGRESS_LEAK_DETECTED', 'Blocked outbound payload: canary value detected.');
        }
      }
      const residual = this.fusion.detect(text);
      if (residual.length > 0) {
        residualCount += residual.length;
        const types = [...new Set(residual.map(r => r.type))];
        this.audit.record({
          sessionId: this.vault.sessionId,
          event: 'egress_blocked',
          countsByType: countEntitiesByType(residual.map(r => r.type)),
          blocked: true,
          errorCode: 'EGRESS_LEAK_DETECTED',
          reason: `Residual sensitive entities detected at egress boundary (${types.join(', ')}).`,
        });
        throw new PrivacyError(
          'EGRESS_LEAK_DETECTED',
          `Blocked outbound payload: residual sensitive entity detected (${types.join(', ')}).`,
          types,
        );
      }
    }

    this.audit.record({
      sessionId: this.vault.sessionId,
      event: 'egress_allowed',
      countsByType: {},
      blocked: false,
      redactedBoxCount: approvedImages,
      reason: `Validated ${textsToCheck.length} text segment(s) and ${approvedImages} image(s); ${residualCount} residual.`,
    });

    const wrapped = {
      payload: request,
      validatedAt: new Date().toISOString(),
      sessionId: this.vault.sessionId,
      entityCount: this.vault.size,
    };

    return Object.defineProperty(wrapped, MODEL_BOUND_SYMBOL, {
      value: true,
      enumerable: false,
      configurable: false,
      writable: false,
    }) as ModelBoundPayload<T>;
  }

  #block(code: PrivacyError['code'], message: string): never {
    this.audit.record({
      sessionId: this.vault.sessionId,
      event: 'egress_blocked',
      countsByType: {},
      blocked: true,
      errorCode: code,
      reason: message,
    });
    throw new PrivacyError(code, message);
  }
}

export class PrivacyLayer {
  readonly sessionId: string;
  readonly policy: PrivacyPolicy;
  readonly vault: PseudonymVault;
  readonly semanticAnalyzer: FieldSemanticAnalyzer;
  readonly fusion: DetectionFusion;
  readonly domSanitizer: DomSanitizer;
  readonly screenshotSanitizer: ScreenshotSanitizer;
  readonly audit: PrivacyAudit;
  readonly egress: EgressGateway;

  constructor(options: PrivacyLayerOptions = {}) {
    this.sessionId = options.sessionId ?? `priv-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    this.policy = options.policy ? createPrivacyPolicy(options.policy) : DEFAULT_PRIVACY_POLICY;
    this.vault = new PseudonymVault(this.sessionId);
    this.semanticAnalyzer = new FieldSemanticAnalyzer();
    const baseDetectors: PiiDetector[] = options.detectors ?? [new RuleBasedDetector()];
    this.fusion = new DetectionFusion(baseDetectors, this.policy.minConfidence);
    if (options.adapters) {
      for (const adapter of options.adapters) this.fusion.addAdapter(adapter);
    }
    this.audit = options.audit ?? new PrivacyAudit();
    this.domSanitizer = new DomSanitizer(
      this.fusion,
      this.semanticAnalyzer,
      this.vault,
      this.policy,
      this.audit,
    );
    this.screenshotSanitizer = new ScreenshotSanitizer(this.sessionId, this.policy, this.audit, {
      redactor: options.imageRedactor,
      visualAdapters: options.visualAdapters,
    });
    this.egress = new EgressGateway(this.vault, this.fusion, this.policy, this.audit);
  }

  sanitizeObservation(raw: RawObservation): SanitizedObservation {
    return this.domSanitizer.sanitizeObservation(raw);
  }

  /** Sanitizes arbitrary text (tool output, action receipt, error message, selection, attachment). */
  sanitizeText(text: string): string {
    if (!text) return text;
    const res = this.domSanitizer.sanitizeText(text);
    if (res.entities.length > 0) {
      this.audit.record({
        sessionId: this.sessionId,
        event: 'text_sanitized',
        countsByType: countEntitiesByType(res.entities.map(e => e.type)),
        blocked: false,
      });
    }
    return res.text;
  }

  sanitizeUrl(url: string): string {
    if (!url) return url;
    return this.policy.sanitizeUrlsAndTitles ? this.domSanitizer.sanitizeUrl(url) : url;
  }

  /** Sanitizes a screenshot and approves its digest in the session EgressGateway. */
  async sanitizeScreenshot(raw: RawScreenshot, boxes: readonly RedactionBox[]): Promise<SanitizedScreenshot> {
    const shot = await this.screenshotSanitizer.sanitize(raw, boxes);
    this.egress.approveScreenshot(shot);
    return shot;
  }

  /** Approves an already-sanitized screenshot produced by this session's sanitizer. */
  approveScreenshot(shot: SanitizedScreenshot): void {
    this.egress.approveScreenshot(shot);
  }

  /** Resets session state: clears in-memory pseudonym mappings and approved image digests. */
  resetSession(): void {
    this.vault.reset();
    this.egress.clear();
    this.audit.record({
      sessionId: this.sessionId,
      event: 'session_reset',
      countsByType: {},
      blocked: false,
    });
  }
}

/**
 * Recursively sanitizes string fields inside a tool result object (excluding base64 image payloads,
 * which must go through ScreenshotSanitizer separately).
 */
export function sanitizeStructuredValue<T>(value: T, sanitizeString: (s: string) => string): T {
  const walk = (v: unknown, key?: string): unknown => {
    if (typeof v === 'string') {
      if (key === 'base64') return v;
      return sanitizeString(v);
    }
    if (Array.isArray(v)) return v.map(item => walk(item));
    if (v && typeof v === 'object' && Object.getPrototypeOf(v) === Object.prototype) {
      return Object.fromEntries(Object.entries(v).map(([k, item]) => [k, walk(item, k)]));
    }
    return v;
  };
  return walk(value) as T;
}
