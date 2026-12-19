// Public entry point for the local CH-23 privacy-processing layer.
export * from './types';
export {
  fastDigest,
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
export { createPrivacyPolicy, DEFAULT_PRIVACY_POLICY } from './policy';
export type { PrivacyAction, PrivacyPolicy } from './policy';
export { countEntitiesByType, PrivacyAudit } from './audit';
export { isCanonicalToken, PseudonymVault } from './vault';
export { DetectionFusion, FieldSemanticAnalyzer, RuleBasedDetector } from './detector';
export type { DetectorAdapter, DetectorContext, PiiDetector } from './detector';
export { computeDomDigest, DomSanitizer } from './dom-sanitizer';
export {
  mapDomBoxesToScreenshot,
  OffscreenCanvasRedactor,
  ScreenshotSanitizer,
} from './screenshot-sanitizer';
export type { ImageRedactor, PixelRedactionRect, VisualDetectorAdapter } from './screenshot-sanitizer';
export { EgressGateway, PrivacyLayer, sanitizeStructuredValue } from './gateway';
export type { OutboundMessageLike, OutboundModelRequest, PrivacyLayerOptions } from './gateway';
