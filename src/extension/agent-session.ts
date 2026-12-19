// A conversation's layer session as the extension makes it: the hand-over policy, the agent's own labels for the
// boundary, `human` for ask_user, no clock on write cards, 15 minutes for ask_user, and the host's write policy,
// blocked sites, privacy layer, and tab placement passed in.
import type { Controller, Result, ScreenshotRedactionInput, Session, SessionConfig, TabsData } from '@src/browser-control';
import type { LayerPort } from '@src/agent/ports';
import { PrivacyError, PrivacyLayer, sanitizeStructuredValue } from '@src/privacy';
import type { RedactionBox } from '@src/privacy';
import type { PageBorder } from './border';

/** The extension's labels, defused wherever page text holds them. */
export const AGENT_LABELS = ['[Nanobrowser note', 'browser-state', 'agent-notes', 'custom-instructions'];

/** ask_user waits 15 minutes in agent sessions: a person may be in another window. */
export const ASK_TIMEOUT_MS = 15 * 60_000;

/** Creates a DOM-grounded screenshot redaction hook backed by the session's PrivacyLayer. */
export function screenshotRedactorFor(privacy: PrivacyLayer) {
  return async (input: ScreenshotRedactionInput): Promise<{ base64: string; width: number; height: number }> => {
    const redactionBoxes: RedactionBox[] = [];
    for (const c of input.candidates) {
      if (c.unseen) {
        redactionBoxes.push({
          token: '[REDACTED]',
          type: 'SECRET_FIELD',
          box: c.box,
          showLabel: false,
          opaqueOnly: true,
        });
        continue;
      }
      if (c.masked) {
        // Masked/password fields NEVER carry raw values — tokenize purely from semantics.
        const token = privacy.vault.tokenizeSemanticField('SECRET_FIELD', `${c.frameId}:${c.nodeId}`);
        redactionBoxes.push({
          token,
          type: 'SECRET_FIELD',
          box: c.box,
          showLabel: true,
        });
        continue;
      }
      if (!c.text) continue;
      const res = privacy.domSanitizer.sanitizeText(c.text, { frameId: c.frameId, nodeId: c.nodeId });
      if (res.entities.length > 0) {
        redactionBoxes.push({
          token: res.tokens[0],
          type: res.entities[0].type,
          box: c.box,
          showLabel: true,
        });
      }
    }
    const sanitized = await privacy.sanitizeScreenshot(
      {
        base64: input.base64,
        mimeType: input.mimeType,
        width: input.width,
        height: input.height,
        viewport: {
          ...input.viewport,
          scale: input.scale,
          // Candidate boxes from observe.ts are already relative to screenshot top-left.
          originX: input.viewport.scrollX,
          originY: input.viewport.scrollY,
        },
        domDigestBefore: `tab:${input.tabId}`,
        domDigestAfter: `tab:${input.tabId}`,
      },
      redactionBoxes,
    );
    return { base64: sanitized.base64, width: sanitized.width, height: sanitized.height };
  };
}

export function createAgentSession(
  controller: Controller,
  config: SessionConfig = {},
  privacy?: PrivacyLayer,
): Session {
  return controller.createSession({
    capabilities: ['human', 'files'],
    // Files come from chat attachments only, never a path on the user's disk.
    uploadSources: ['attachments'],
    handover: true,
    confirmTimeoutMs: Infinity,
    askTimeoutMs: ASK_TIMEOUT_MS,
    boundary: { labels: AGENT_LABELS },
    ...(privacy ? { redactScreenshot: screenshotRedactorFor(privacy) } : {}),
    ...config,
  });
}

/**
 * The tab a `screenshot` captures, found as the session finds it: a ref names its own tab, then `tabId`, then the
 * session's active tab. Null for a ref the session does not know: the call fails, and nothing needs hiding.
 */
export function screenshotTab(session: Session, args: Record<string, unknown>): number | null {
  if (typeof args.ref === 'string') return session.controller.registry.get(args.ref)?.tabId ?? null;
  if (typeof args.tabId === 'number') return args.tabId;
  return session.activeTabId;
}

/** A page dialog blocks the page: a script put into it would wait until the dialog is closed. */
function dialogOpen(session: Session, tabId: number): boolean {
  return session.hasTab(tabId) && session.controller.tabState(tabId).pending.some(m => m.kind === 'dialog');
}

/**
 * The loop's view of a session (src/agent/ports.ts).
 * Routes every observation, tool result, URL, title, and screenshot through the session's PrivacyLayer
 * before returning to the agent loop (fail closed on error).
 */
export function layerPort(
  session: Session,
  border?: Pick<PageBorder, 'around'>,
  privacy: PrivacyLayer = new PrivacyLayer({ sessionId: session.id }),
): LayerPort {
  const sanitizeResult = (result: Result): Result => {
    try {
      const sanitizeStr = (s: string) => privacy.sanitizeText(s);
      const rawPage = result.page;
      const safePage = rawPage
        ? {
            ...rawPage,
            url: privacy.sanitizeUrl(rawPage.url),
            title: sanitizeStr(rawPage.title),
            ...(rawPage.snapshot !== undefined ? { snapshot: sanitizeStr(rawPage.snapshot) } : {}),
            ...(rawPage.diff !== undefined ? { diff: sanitizeStructuredValue(rawPage.diff, sanitizeStr) } : {}),
          }
        : undefined;
      const safeData =
        result.data !== undefined ? sanitizeStructuredValue(result.data, sanitizeStr) : undefined;
      const rawError = result.error;
      const safeError = rawError
        ? {
            ...rawError,
            message: sanitizeStr(rawError.message),
            hint: sanitizeStr(rawError.hint),
            ...(rawError.details !== undefined ? { details: sanitizeStructuredValue(rawError.details, sanitizeStr) } : {}),
          }
        : undefined;
      const safeReceipt =
        result.receipt !== undefined ? sanitizeStructuredValue(result.receipt, sanitizeStr) : undefined;
      return {
        ...result,
        text: sanitizeStr(result.text),
        ...(safePage !== undefined ? { page: safePage } : {}),
        ...(safeData !== undefined ? { data: safeData } : {}),
        ...(safeError !== undefined ? { error: safeError } : {}),
        ...(safeReceipt !== undefined ? { receipt: safeReceipt } : {}),
      };
    } catch (err) {
      const msg = err instanceof PrivacyError ? err.message : 'Local privacy sanitization failed.';
      return {
        ...result,
        ok: false,
        data: undefined,
        page: undefined,
        error: {
          code: 'CAPTURE_FAILED',
          message: msg,
          delivered: 'unknown',
          hint: 'Re-observe after resolving the error.',
        },
        text: `error PRIVACY_BLOCKED: ${msg}`,
      };
    }
  };

  return {
    call: async (tool, args, signal) => {
      const run = () => session.call(tool, args, { signal });
      let raw: Result;
      if (tool !== 'screenshot' || !border) {
        raw = await run();
      } else {
        const tabId = screenshotTab(session, args);
        raw = tabId === null || dialogOpen(session, tabId) ? await run() : await border.around(tabId, run);
      }
      return sanitizeResult(raw);
    },
    async tabs() {
      const result = await session.call('tabs', { action: 'list' });
      const raw = (result.data as TabsData | undefined) ?? { tabs: [], activeTabId: session.activeTabId };
      return {
        activeTabId: raw.activeTabId,
        tabs: raw.tabs.map(t => ({
          ...t,
          url: privacy.sanitizeUrl(t.url),
          title: privacy.sanitizeText(t.title),
        })),
      };
    },
    tabInfo(tabId) {
      if (!session.hasTab(tabId)) return null;
      const state = session.controller.tabState(tabId);
      return { rev: state.rev, pending: [...state.pending] };
    },
    wrap: (text, source) => session.wrap(privacy.sanitizeText(text), source),
  };
}
