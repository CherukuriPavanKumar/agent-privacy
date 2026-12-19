// End-to-end privacy vertical-slice integration test driving Nanobrowser's real AgentLoop
// with fake-indexeddb, a scripted model, a synthetic page observation, and a real PNG redactor.
import 'fake-indexeddb/auto';
import { afterEach, describe, expect, it } from 'vitest';
import { AgentLoop } from '@src/agent/loop';
import type { LayerPort } from '@src/agent/ports';
import { toolsForRun } from '@src/agent/tools';
import type { ContentSource, Result } from '@src/browser-control';
import { ScriptedModel } from '@src/llm/scripted';
import { createConversation } from '@src/store/conversations';
import { closeDb } from '@src/store/db';
import { PrivacyLayer, sanitizeStructuredValue } from '../index';
import type { RedactionBox } from '../index';
import {
  createSolidPng,
  decodePng,
  encodePng,
  getPixel,
  NodePngRedactor,
  OPAQUE_MASK_RGBA,
  paintRect,
} from '../testing/png-redactor';

afterEach(async () => {
  await closeDb();
});

const CANARIES = [
  'john.rao@example.com',
  'JOHN.RAO@EXAMPLE.COM',
  '+919876543210',
  'ABCDE1234F',
  '27ABCDE1234F1Z0',
  '2345 6789 0124',
  '4532 0151 1283 0366',
  'SBIN0001234',
  'john.rao@okhdfcbank',
  'sk-proj-SYNTHETICCANARY9876543210abcdef',
  'CANARY_PWD_DO_NOT_SERIALIZE_99!',
  'dynamic.canary@example.com',
  '29PQRST5678L1ZW',
  'HDFC0004567',
];

describe('AgentLoop privacy-preserving vertical slice', () => {
  it('sanitizes DOM snapshots, screenshots, and subsequent dynamic observations before reaching the model', async () => {
    const redactor = new NodePngRedactor();
    const privacy = new PrivacyLayer({ sessionId: 'e2e-1', imageRedactor: redactor });
    privacy.egress.setCanaries(CANARIES);

    let step = 0;
    const rawEmailPng = createSolidPng(300, 150, [255, 255, 255, 255]);
    // Simulate sensitive text rendered at CSS (20, 20, 120, 24).
    paintRect(rawEmailPng, 20, 20, 120, 24, [220, 38, 38, 255]);
    const rawShotBase64 = encodePng(rawEmailPng);

    const makeSnapshot = (dynamic: boolean): Result => ({
      ok: true,
      page: {
        tabId: 1,
        url: 'http://localhost:8787/privacy-synthetic.html?user=john.rao@example.com',
        title: 'CH-23 Synthetic Portal - john.rao@example.com',
        rev: dynamic ? 2 : 1,
        changed: 'full',
      },
      text: [
        'snapshot · tab 1 · rev ' + (dynamic ? 2 : 1),
        'heading "Account Summary"',
        'text "Primary contact: john.rao@example.com · Duplicate: JOHN.RAO@EXAMPLE.COM"',
        'text "Phone: +919876543210 · PAN: ABCDE1234F · GSTIN: 27ABCDE1234F1Z0"',
        'text "Aadhaar: 2345 6789 0124 · IFSC: SBIN0001234 · UPI: john.rao@okhdfcbank"',
        'text "API: sk-proj-SYNTHETICCANARY9876543210abcdef"',
        'textbox "Email" value="john.rao@example.com"',
        'textbox "Card" value="4532 0151 1283 0366"',
        'textbox "Password" value="••••••" (masked)',
        'text "Order #849201 · Total INR 14,599.00"',
        ...(dynamic
          ? ['text "Loaded record: gstin 29PQRST5678L1ZW, email dynamic.canary@example.com, ifsc HDFC0004567."']
          : []),
      ].join('\n'),
    });

    // Layer adapter mirroring src/extension/agent-session.ts.
    const layer: LayerPort = {
      async call(tool, _args): Promise<Result> {
        if (tool === 'snapshot') {
          const raw = makeSnapshot(step >= 1);
          return {
            ...raw,
            text: privacy.sanitizeText(raw.text),
            page: raw.page
              ? {
                  ...raw.page,
                  url: privacy.sanitizeUrl(raw.page.url),
                  title: privacy.sanitizeText(raw.page.title),
                }
              : undefined,
          };
        }
        if (tool === 'screenshot') {
          const emailRes = privacy.domSanitizer.sanitizeText('john.rao@example.com', {
            frameId: 'main',
            nodeId: 'email-el',
          });
          const boxes: RedactionBox[] = [
            {
              token: emailRes.tokens[0],
              type: emailRes.entities[0].type,
              box: { x: 20, y: 20, width: 120, height: 24 },
              showLabel: true,
            },
          ];
          const shot = await privacy.sanitizeScreenshot(
            {
              base64: rawShotBase64,
              mimeType: 'image/png',
              width: 300,
              height: 150,
              viewport: {
                scrollX: 0,
                scrollY: 0,
                width: 300,
                height: 150,
                contentWidth: 300,
                contentHeight: 150,
                scale: 1,
              },
              domDigestBefore: 'd1',
              domDigestAfter: 'd1',
            },
            boxes,
          );
          return {
            ok: true,
            data: { mimeType: shot.mimeType, base64: shot.base64, width: shot.width, height: shot.height },
            text: `screenshot · tab 1 · ${shot.width}×${shot.height} px · ${shot.redactedCount} masked`,
          };
        }
        if (tool === 'click') {
          step++;
          return sanitizeStructuredValue<Result>(
            {
              ok: true,
              text: `click · tab 1 · button "Load Dynamic Record"`,
              receipt: {
                action: 'click',
                target: '[r1] button "Load Dynamic Record"',
                mechanism: 'pointer' as const,
                dispatched: true,
                effect: { verdict: 'changed' as const, signals: [] },
              },
            },
            s => privacy.sanitizeText(s),
          );
        }
        return { ok: false, text: `unknown tool ${tool}` };
      },
      async tabs() {
        return {
          activeTabId: 1,
          tabs: [
            {
              tabId: 1,
              active: true,
              url: privacy.sanitizeUrl('http://localhost:8787/privacy-synthetic.html?user=john.rao@example.com'),
              title: privacy.sanitizeText('CH-23 Synthetic Portal - john.rao@example.com'),
            },
          ],
        };
      },
      tabInfo: () => ({ rev: step + 1, pending: [] }),
      wrap: (text: string, _source: ContentSource) => privacy.sanitizeText(text),
    };

    const capturedPrompts: string[] = [];
    const capturedImages: string[] = [];

    const scripted = new ScriptedModel([
      // Turn 1: inspect screenshot and trigger dynamic update.
      {
        toolCalls: [
          { name: 'screenshot', input: { tabId: 1 } },
          { name: 'click', input: { target: { role: 'button', name: 'Load Dynamic Record' } } },
        ],
      },
      // Turn 2: take a second snapshot after dynamic update.
      {
        toolCalls: [{ name: 'snapshot', input: { tabId: 1 } }],
      },
      // Turn 3: finish with summary referencing placeholders.
      {
        toolCalls: [
          {
            name: 'done',
            input: {
              outcome: 'success',
              summary: 'Inspected page safely using pseudonymized placeholders [EMAIL_1], [PHONE_1], [PAN_1].',
            },
          },
        ],
      },
    ]);

    const conversation = await createConversation({ mode: 'auto', tabs: [1] });

    const loop = new AgentLoop({
      conversationId: conversation.id,
      runId: 'run-e2e-1',
      model: {
        ref: { providerId: 'fake', model: 'scripted' },
        chat: scripted.chat(),
        profile: {
          contextWindow: 128_000,
          maxOutput: 4096,
          vision: true,
          reasoning: 'none',
        },
        reasoning: 'none',
      },
      system: 'You are a helpful browser assistant.',
      tools: toolsForRun({ vision: true }),
      layer,
      host: { handover: async () => 'cancelled' },
      signal: new AbortController().signal,
      emit: () => undefined,
      turnCap: 10,
      egress: privacy.egress,
    });

    await loop.writer.userMessage('Inspect the synthetic test portal and summarize its structure.');
    const end = await loop.run();

    for (const call of scripted.calls) {
      capturedPrompts.push(JSON.stringify(call.prompt));
      for (const msg of call.prompt) {
        if (!Array.isArray(msg.content)) continue;
        for (const part of msg.content as Array<{ type: string; data?: unknown; image?: unknown; mediaType?: string }>) {
          if (part.type === 'file' && part.data !== undefined) {
            const d = part.data;
            if (typeof d === 'string') {
              capturedImages.push(d);
            } else if (d && typeof d === 'object' && typeof (d as { data?: unknown }).data === 'string') {
              capturedImages.push((d as { data: string }).data);
            } else if (d instanceof Uint8Array || ArrayBuffer.isView(d)) {
              capturedImages.push(Buffer.from(d.buffer, d.byteOffset, d.byteLength).toString('base64'));
            }
          } else if (part.type === 'image' && typeof part.image === 'string') {
            capturedImages.push(part.image);
          }
        }
      }
    }

    expect(end.status).toBe('done');
    expect(end.outcome).toBe('success');
    expect(capturedPrompts.length).toBeGreaterThanOrEqual(3);

    // Every single serialized outbound prompt must be completely free of all synthetic canaries.
    for (const prompt of capturedPrompts) {
      for (const canary of CANARIES) {
        expect(prompt).not.toContain(canary);
      }
    }

    // Model received consistent canonical placeholders and preserved structure across turns.
    const finalPrompt = capturedPrompts[capturedPrompts.length - 1];
    expect(finalPrompt).toContain('Account Summary');
    expect(finalPrompt).toContain('Order #849201');
    expect(finalPrompt).toContain('[EMAIL_1]');
    expect(finalPrompt).toContain('[EMAIL_2]'); // dynamic email got next token
    expect(finalPrompt).toContain('[PHONE_1]');
    expect(finalPrompt).toContain('[PAN_1]');
    expect(finalPrompt).toContain('[GSTIN_1]');
    expect(finalPrompt).toContain('[GSTIN_2]'); // dynamic GSTIN got next token
    expect(finalPrompt).toContain('[AADHAAR_1]');
    expect(finalPrompt).toContain('[CARD_1]');
    expect(finalPrompt).toContain('[IFSC_1]');
    expect(finalPrompt).toContain('[IFSC_2]');
    expect(finalPrompt).toContain('[UPI_1]');
    expect(finalPrompt).toContain('[API_KEY_1]');

    // Verify screenshot pixels were opaquely masked and token matched DOM `[EMAIL_1]`.
    expect(redactor.paintedRects).toHaveLength(1);
    expect(redactor.paintedRects[0].token).toBe('[EMAIL_1]');
    expect(capturedImages.length).toBeGreaterThanOrEqual(1);
    const decodedShot = decodePng(capturedImages[0]);
    expect(getPixel(decodedShot, 40, 30)).toEqual(OPAQUE_MASK_RGBA);
    expect(getPixel(decodedShot, 250, 120)).toEqual([255, 255, 255, 255]);
  });

  it('blocks outbound model call completely when a raw canary bypasses the observation sanitizer', async () => {
    const privacy = new PrivacyLayer({ sessionId: 'e2e-block' });
    const leakyEmail = 'bypassed.canary@example.com';
    privacy.egress.setCanaries([leakyEmail]);

    const scripted = new ScriptedModel([{ text: 'should never be called' }]);

    const leakyLayer: LayerPort = {
      call: async () => ({
        ok: true,
        text: `UNSANITIZED ${leakyEmail}`,
        page: { tabId: 1, url: 'http://localhost:8787/privacy-synthetic.html', title: 'Test', rev: 1, changed: 'full' },
      }),
      tabs: async () => ({
        activeTabId: 1,
        tabs: [{ tabId: 1, active: true, url: 'http://localhost:8787/privacy-synthetic.html', title: 'Test' }],
      }),
      tabInfo: () => ({ rev: 1, pending: [] }),
      wrap: text => text,
    };

    const conversation = await createConversation({ mode: 'auto', tabs: [1] });
    const loop = new AgentLoop({
      conversationId: conversation.id,
      runId: 'run-block',
      model: {
        ref: { providerId: 'fake', model: 'scripted' },
        chat: scripted.chat(),
        profile: { contextWindow: 128_000, maxOutput: 4096, vision: true, reasoning: 'none' },
        reasoning: 'none',
      },
      system: 'You are a helpful browser assistant.',
      tools: toolsForRun({ vision: true }),
      layer: leakyLayer,
      host: { handover: async () => 'cancelled' },
      signal: new AbortController().signal,
      emit: () => undefined,
      turnCap: 5,
      egress: privacy.egress,
    });

    await loop.writer.userMessage('Inspect the page.');
    const end = await loop.run();

    expect(scripted.calls).toHaveLength(0);
    expect(end.status).toBe('failed');
    expect(end.reason).toContain('Blocked outbound payload');
    expect(end.reason).not.toContain(leakyEmail);
  });
});
