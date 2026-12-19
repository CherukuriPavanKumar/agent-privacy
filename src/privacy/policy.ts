// Privacy policy configuration: governs how each detected entity type is handled and enforces fail-closed invariants.
import type { PiiEntityType } from './types';

export type PrivacyAction = 'pseudonymize' | 'mask' | 'block';

export interface PrivacyPolicy {
  /** Action to apply for each detected entity category. */
  actions: Record<PiiEntityType, PrivacyAction>;
  /** Always true: password field values are masked semantically and never read or serialized. */
  readonly allowPasswordValueRead: false;
  /** Always true: fail closed on sanitizer exceptions, screenshot failure, mutation, or egress leaks. */
  readonly failClosed: true;
  /** Sanitize URLs and page titles in observations and headers. */
  sanitizeUrlsAndTitles: boolean;
  /** Sanitize tool error messages and action receipts before returning to the agent. */
  redactErrorMessages: boolean;
  /** Require screenshots sent to remote models to carry a valid sanitizer integrity hash. */
  requireSanitizedScreenshots: boolean;
  /** Block screenshot transmission if unmappable/mutated sensitive regions are detected. */
  blockOnScreenshotUncertainty: boolean;
  /** Minimum detector confidence threshold for non-semantic rule/adapter detections. */
  minConfidence: number;
}

export const DEFAULT_PRIVACY_POLICY: PrivacyPolicy = {
  actions: {
    EMAIL: 'pseudonymize',
    PHONE: 'pseudonymize',
    CARD: 'pseudonymize',
    PAN: 'pseudonymize',
    AADHAAR: 'pseudonymize',
    GSTIN: 'pseudonymize',
    IFSC: 'pseudonymize',
    UPI: 'pseudonymize',
    API_KEY: 'pseudonymize',
    CREDENTIAL: 'pseudonymize',
    SECRET_FIELD: 'mask',
    PASSWORD: 'mask',
  },
  allowPasswordValueRead: false,
  failClosed: true,
  sanitizeUrlsAndTitles: true,
  redactErrorMessages: true,
  requireSanitizedScreenshots: true,
  blockOnScreenshotUncertainty: true,
  minConfidence: 0.6,
};

export function createPrivacyPolicy(overrides?: Partial<Omit<PrivacyPolicy, 'allowPasswordValueRead' | 'failClosed'>>): PrivacyPolicy {
  return {
    ...DEFAULT_PRIVACY_POLICY,
    ...overrides,
    actions: {
      ...DEFAULT_PRIVACY_POLICY.actions,
      ...(overrides?.actions ?? {}),
      // Password fields can never be relaxed.
      PASSWORD: 'mask',
    },
    allowPasswordValueRead: false,
    failClosed: true,
  };
}
