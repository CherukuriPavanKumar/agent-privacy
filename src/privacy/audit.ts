// PrivacyAudit records non-sensitive metadata about detections, redactions, and blocked transmissions.
// Raw PII values are never accepted or stored here.
import type { PiiEntityType, PrivacyAuditEvent } from './types';

const DEFAULT_MAX_EVENTS = 500;

export class PrivacyAudit {
  #events: PrivacyAuditEvent[] = [];
  readonly #maxEvents: number;
  #listeners = new Set<(event: PrivacyAuditEvent) => void>();

  constructor(maxEvents = DEFAULT_MAX_EVENTS) {
    this.#maxEvents = Math.max(10, maxEvents);
  }

  record(event: Omit<PrivacyAuditEvent, 'at'> & { at?: string }): PrivacyAuditEvent {
    // Copy only explicitly allowed non-sensitive fields.
    const counts: Partial<Record<PiiEntityType, number>> = {};
    for (const [k, v] of Object.entries(event.countsByType)) {
      if (typeof v === 'number' && v > 0) counts[k as PiiEntityType] = v;
    }
    const safe: PrivacyAuditEvent = {
      at: event.at ?? new Date().toISOString(),
      sessionId: event.sessionId,
      event: event.event,
      countsByType: counts,
      blocked: Boolean(event.blocked),
      ...(event.errorCode ? { errorCode: event.errorCode } : {}),
      ...(event.reason ? { reason: event.reason } : {}),
      ...(event.unsupportedCount !== undefined ? { unsupportedCount: event.unsupportedCount } : {}),
      ...(event.mutationDetected !== undefined ? { mutationDetected: event.mutationDetected } : {}),
      ...(event.redactedBoxCount !== undefined ? { redactedBoxCount: event.redactedBoxCount } : {}),
      ...(event.durationMs !== undefined ? { durationMs: event.durationMs } : {}),
    };
    this.#events.push(safe);
    while (this.#events.length > this.#maxEvents) this.#events.shift();
    for (const listener of this.#listeners) listener(safe);
    return safe;
  }

  events(): readonly PrivacyAuditEvent[] {
    return [...this.#events];
  }

  summary(): {
    totalEvents: number;
    blockedCount: number;
    countsByType: Partial<Record<PiiEntityType, number>>;
  } {
    const countsByType: Partial<Record<PiiEntityType, number>> = {};
    let blockedCount = 0;
    for (const e of this.#events) {
      if (e.blocked) blockedCount++;
      for (const [k, v] of Object.entries(e.countsByType)) {
        const key = k as PiiEntityType;
        countsByType[key] = (countsByType[key] ?? 0) + (v ?? 0);
      }
    }
    return { totalEvents: this.#events.length, blockedCount, countsByType };
  }

  onEvent(listener: (event: PrivacyAuditEvent) => void): () => void {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  }

  clear(): void {
    this.#events = [];
  }
}

export function countEntitiesByType(types: Iterable<PiiEntityType>): Partial<Record<PiiEntityType, number>> {
  const counts: Partial<Record<PiiEntityType, number>> = {};
  for (const t of types) counts[t] = (counts[t] ?? 0) + 1;
  return counts;
}
