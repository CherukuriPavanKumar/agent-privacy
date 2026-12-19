// Core data contracts for the local CH-23 privacy-processing layer.
// Branded types prevent raw browser observations from being passed where sanitized
// observations or validated model-bound payloads are required.

export type PiiEntityType =
  | 'EMAIL'
  | 'PHONE'
  | 'CARD'
  | 'PAN'
  | 'AADHAAR'
  | 'GSTIN'
  | 'IFSC'
  | 'UPI'
  | 'API_KEY'
  | 'PASSWORD'
  | 'SECRET_FIELD'
  | 'CREDENTIAL';

export type DetectionSource = 'rule' | 'semantic' | 'adapter';

export type UnsupportedReason =
  | 'canvas'
  | 'webgl'
  | 'pdf'
  | 'image'
  | 'svg_text'
  | 'cross_origin_iframe_unreadable'
  | 'closed_shadow_root'
  | 'unreadable_field';

export type PrivacyErrorCode =
  | 'RAW_OBSERVATION_BLOCKED'
  | 'UNSANITIZED_SCREENSHOT_BLOCKED'
  | 'SANITIZATION_FAILED'
  | 'DETECTION_INVALID'
  | 'DOM_MUTATED'
  | 'SCREENSHOT_REDACTION_FAILED'
  | 'COORDINATE_MAPPING_FAILED'
  | 'EGRESS_LEAK_DETECTED'
  | 'PASSWORD_VALUE_REJECTED'
  | 'UNSUPPORTED_SENSITIVE_PAGE'
  | 'POLICY_BLOCKED';

/** Error thrown when privacy processing or egress validation fails closed. Never carries raw PII. */
export class PrivacyError extends Error {
  readonly code: PrivacyErrorCode;
  readonly entityTypes: readonly PiiEntityType[];

  constructor(code: PrivacyErrorCode, message: string, entityTypes: readonly PiiEntityType[] = []) {
    super(message);
    this.name = 'PrivacyError';
    this.code = code;
    this.entityTypes = [...entityTypes];
  }
}

// Runtime + compile-time brand markers.
export const RAW_OBSERVATION_SYMBOL = Symbol.for('ch23.privacy.rawObservation');
export const SANITIZED_OBSERVATION_SYMBOL = Symbol.for('ch23.privacy.sanitizedObservation');
export const SANITIZED_SCREENSHOT_SYMBOL = Symbol.for('ch23.privacy.sanitizedScreenshot');
export const MODEL_BOUND_SYMBOL = Symbol.for('ch23.privacy.modelBound');

declare const rawBrand: unique symbol;
declare const sanitizedObsBrand: unique symbol;
declare const sanitizedShotBrand: unique symbol;
declare const modelBoundBrand: unique symbol;

export interface BoundingBox {
  /** CSS pixels relative to the frame/viewport or screenshot origin as documented by the field. */
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface ViewportMetrics {
  scrollX: number;
  scrollY: number;
  width: number;
  height: number;
  contentWidth: number;
  contentHeight: number;
  /** Device/screenshot pixels per CSS pixel (accounts for DPR and zoom). */
  scale: number;
  /** Optional browser zoom factor if reported separately from DPR. */
  zoom?: number;
  /** Optional top-left origin of a clipped or full-page screenshot in CSS document coordinates. */
  originX?: number;
  originY?: number;
}

export interface FieldSemanticInput {
  tag: string;
  type?: string;
  autocomplete?: string;
  name?: string;
  id?: string;
  labels?: string[];
  ariaLabel?: string;
  placeholder?: string;
  formRole?: string;
  formAction?: string;
  formMethod?: string;
  formInputCount?: number;
  nearbyText?: string;
  isContentEditable?: boolean;
}

export interface FieldSemantics {
  tag: string;
  isPassword: boolean;
  isSecretField: boolean;
  isSensitive: boolean;
  inferredType?: PiiEntityType;
  confidence: number;
  reasons: string[];
}

export interface RawTextNode {
  nodeId: string;
  frameId: string;
  text: string;
  box?: BoundingBox;
  /** Offset of this frame relative to the top-level viewport in CSS pixels. */
  frameOffset?: { x: number; y: number };
  inShadowDom?: boolean;
  isContentEditable?: boolean;
}

/**
 * Local representation of an input/textarea/contenteditable field.
 * Security invariant: password fields must NEVER supply `value`.
 */
export interface RawElementField {
  fieldId: string;
  frameId: string;
  semantics: FieldSemanticInput;
  /** Value for non-password fields only. Must be omitted for password fields. */
  value?: string;
  /** True when the field holds non-empty content (safe to set for passwords without reading the value). */
  hasValue?: boolean;
  attributes?: Record<string, string>;
  box?: BoundingBox;
  frameOffset?: { x: number; y: number };
  inShadowDom?: boolean;
  visible?: boolean;
}

export interface UnsupportedRegion {
  reason: UnsupportedReason;
  frameId?: string;
  description: string;
  box?: BoundingBox;
}

export interface RawFrameObservation {
  frameId: string;
  url: string;
  title?: string;
  isCrossOrigin?: boolean;
  captured: boolean;
  skipReason?: string;
  textNodes: RawTextNode[];
  fields: RawElementField[];
  unsupportedRegions?: UnsupportedRegion[];
}

export interface RawObservationData {
  tabId?: number;
  sessionId: string;
  url: string;
  title: string;
  viewport: ViewportMetrics;
  frames: RawFrameObservation[];
  /** Digest taken at the start of capture to detect mid-capture DOM mutation. */
  domDigestBefore: string;
  /** Digest taken at the end of capture; if different from `domDigestBefore`, sanitization fails closed. */
  domDigestAfter: string;
  capturedAt: string;
  rawOutlineText?: string;
}

export type RawObservation = RawObservationData & {
  readonly [RAW_OBSERVATION_SYMBOL]: true;
  readonly [rawBrand]: 'RawObservation';
};

export interface RawScreenshot {
  base64: string;
  mimeType: 'image/png' | 'image/jpeg' | 'image/webp';
  width: number;
  height: number;
  viewport: ViewportMetrics;
  domDigestBefore: string;
  domDigestAfter?: string;
  /** Optional clip region in CSS document coordinates. */
  clip?: BoundingBox;
}

export interface DetectedSpan {
  type: PiiEntityType;
  /** UTF-16 code-unit start index (inclusive). */
  start: number;
  /** UTF-16 code-unit end index (exclusive). */
  end: number;
  /** Raw matched substring (local only; NEVER serialized to remote model). */
  rawValue: string;
  /** Normalized canonical key for session-consistent pseudonymization. */
  normalizedValue: string;
  confidence: number;
  source: DetectionSource;
  reason?: string;
}

export interface DetectedEntity {
  id: string;
  type: PiiEntityType;
  source: DetectionSource;
  confidence: number;
  /** Canonical pseudonym token (e.g., `[EMAIL_1]`). */
  token: string;
  frameId?: string;
  nodeId?: string;
  fieldId?: string;
  attributeName?: string;
  start?: number;
  end?: number;
  box?: BoundingBox;
  frameOffset?: { x: number; y: number };
  reason?: string;
  /** True for semantic password/secret masks where no raw value was read or stored. */
  semanticOnly?: boolean;
}

export interface RedactionBox {
  token: string;
  type: PiiEntityType;
  /** Bounding box in CSS pixels relative to top-level viewport. */
  box: BoundingBox;
  /** Whether to draw the canonical token label inside the opaque rectangle when space permits. */
  showLabel: boolean;
  /** True when the box represents an unreadable/unplaced frame or unsupported sensitive region. */
  opaqueOnly?: boolean;
}

export interface SanitizedTextNode {
  nodeId: string;
  frameId: string;
  text: string;
  replacedCount: number;
  tokens: string[];
}

export interface SanitizedField {
  fieldId: string;
  frameId: string;
  tag: string;
  name?: string;
  id?: string;
  label?: string;
  isPassword: boolean;
  isSensitive: boolean;
  /** Sanitized value or canonical semantic token (e.g. `[PASSWORD_1]`). */
  value?: string;
  attributes: Record<string, string>;
  tokens: string[];
}

export interface SanitizedFrameObservation {
  frameId: string;
  url: string;
  title?: string;
  captured: boolean;
  skipReason?: string;
  textNodes: SanitizedTextNode[];
  fields: SanitizedField[];
  unsupportedRegions: UnsupportedRegion[];
}

export interface SanitizedObservationData {
  sessionId: string;
  tabId?: number;
  url: string;
  title: string;
  viewport: ViewportMetrics;
  frames: SanitizedFrameObservation[];
  /** Sanitized combined outline text ready for model context. */
  text: string;
  /** Non-sensitive metadata about entities replaced (contains NO raw values). */
  entities: DetectedEntity[];
  /** DOM-grounded boxes for screenshot redaction, sharing the exact same canonical tokens. */
  redactionBoxes: RedactionBox[];
  unsupportedRegions: UnsupportedRegion[];
  domDigest: string;
  sanitizedAt: string;
}

export type SanitizedObservation = SanitizedObservationData & {
  readonly [SANITIZED_OBSERVATION_SYMBOL]: true;
  readonly [sanitizedObsBrand]: 'SanitizedObservation';
};

export interface SanitizedScreenshotData {
  base64: string;
  mimeType: 'image/png' | 'image/jpeg' | 'image/webp';
  width: number;
  height: number;
  scale: number;
  /** Number of sensitive boxes painted opaquely. */
  redactedCount: number;
  /** Canonical tokens rendered or represented in redacted boxes. */
  tokens: string[];
  /** Integrity hash of the sanitized base64 payload (used by EgressGateway). */
  integrityHash: string;
  sanitizedAt: string;
}

export type SanitizedScreenshot = SanitizedScreenshotData & {
  readonly [SANITIZED_SCREENSHOT_SYMBOL]: true;
  readonly [sanitizedShotBrand]: 'SanitizedScreenshot';
};

export interface ModelBoundPayloadData<T> {
  payload: T;
  validatedAt: string;
  sessionId: string;
  entityCount: number;
}

export type ModelBoundPayload<T> = ModelBoundPayloadData<T> & {
  readonly [MODEL_BOUND_SYMBOL]: true;
  readonly [modelBoundBrand]: 'ModelBoundPayload';
};

export interface PrivacyAuditEvent {
  at: string;
  sessionId: string;
  event:
    | 'observation_sanitized'
    | 'screenshot_sanitized'
    | 'text_sanitized'
    | 'egress_allowed'
    | 'egress_blocked'
    | 'sanitization_blocked'
    | 'session_reset';
  countsByType: Partial<Record<PiiEntityType, number>>;
  blocked: boolean;
  errorCode?: PrivacyErrorCode;
  reason?: string;
  unsupportedCount?: number;
  mutationDetected?: boolean;
  redactedBoxCount?: number;
  durationMs?: number;
}

/** Wraps plain raw observation data with the RawObservation brand marker. */
export function markRawObservation(data: RawObservationData): RawObservation {
  return Object.defineProperty({ ...data }, RAW_OBSERVATION_SYMBOL, {
    value: true,
    enumerable: false,
    configurable: false,
    writable: false,
  }) as RawObservation;
}

export function isRawObservation(value: unknown): value is RawObservation {
  return typeof value === 'object' && value !== null && RAW_OBSERVATION_SYMBOL in value;
}

export function isSanitizedObservation(value: unknown): value is SanitizedObservation {
  return typeof value === 'object' && value !== null && SANITIZED_OBSERVATION_SYMBOL in value;
}

export function isSanitizedScreenshot(value: unknown): value is SanitizedScreenshot {
  return typeof value === 'object' && value !== null && SANITIZED_SCREENSHOT_SYMBOL in value;
}

export function isModelBoundPayload<T>(value: unknown): value is ModelBoundPayload<T> {
  return typeof value === 'object' && value !== null && MODEL_BOUND_SYMBOL in value;
}
