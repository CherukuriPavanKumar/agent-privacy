# Privacy Architecture Audit (CH-23 M1)

This audit traces the checked-out Nanobrowser repository (`0.3.0`, commit `09ffdf4`) to map every browser observation, screenshot capture, history/storage write, action execution path, and external model egress path before integrating the local privacy-processing layer.

---

## 1. Existing Architecture Relevant to Privacy

Nanobrowser is a WXT-built Chrome Manifest V3 extension (`wxt.config.ts`, `entrypoints/background.ts`) with strict ESLint import boundaries (`eslint.config.js`):

- **`src/browser-control/`** — Deterministic browser control layer using `chrome.debugger` (CDP) via Puppeteer-core (`PuppeteerFrameTopology` in `src/browser-control/host/frame-topology.ts`). Exposes a single entry point (`src/browser-control/index.ts`).
  - `protocol/` — Request/result types, zod schemas, error codes, tool catalogue (`TOOL_SPECS`).
  - `core/perception/` — AX tree capture (`captureTier1`), layout snapshots (`DOMSnapshot.captureSnapshot`), outline construction (`buildObservation`, `buildFrameTree`), masking (`isSensitiveField`, `isSecretField`, `MASK`), content reading (`renderContent`), diffs (`diffLines`).
  - `core/tools/` — Read-only tools (`snapshot`, `find`, `read`, `screenshot` in `observe.ts`; `blankBoxes`, `drawLabels` in `labels.ts`), action tools (`click`, `hover`, `scroll` in `act.ts`; `set`, `type`, `press` in `text.ts`; `fillForm` in `fill.ts`; `upload`, `navigate`, `tabs`, `wait`, `dialog`).
  - `core/redact.ts` — Argument redaction for audit logs (`redactArgs`) and tab-scoped secret scrubbing (`rememberSecret`, `maskSecrets`).
  - `core/text.ts` — Untrusted page-content boundary wrapping (`untrusted`), quote escaping (`quote`), label defusing (`defuseQuotes`).
  - `host/page-port.ts` — `PuppeteerPagePort.screenshot()` issuing raw `Page.captureScreenshot`.
- **`src/agent/`** — Single-loop agent (no Chrome APIs directly; talks via `LayerPort` and `HostPort` in `src/agent/ports.ts`).
  - `loop.ts` — `AgentLoop` managing turns, tool batches, context management, `firstTurn()` outline attachment, `storeHeader()` `<browser-state>` header, `afterToolCall()`, `#screenshotImage()`, and `#stream()`.
  - `context.ts` — `toModelMessages()` converting IndexedDB branch entries into Vercel AI SDK `ModelMessage[]`.
  - `header.ts` — `browserState()` formatting active/other tab titles, URLs, pending dialogs, and URL changes.
  - `compaction.ts` — `runCompaction()`, `runShorten()`, `summarise()`, `ledgerLines()` summarizing older turns and calling `streamTurn()`.
  - `attachments.ts` — `attachmentParts()` and `readAttachment()` inlining user-attached files and text selections.
  - `records.ts` — `RunWriter` persisting messages, intents, tool results, and UI entries to IndexedDB.
  - `export.ts` — `conversationMarkdown()` exporting a branch to Markdown.
- **`src/llm/`** — Browser-agnostic Vercel AI SDK gateway (`streamTurn()` in `src/llm/stream.ts`, `transcribeAudio()` in `src/llm/transcribe.ts`, `testConnection()` in `src/llm/connection.ts`).
- **`src/extension/`** — Worker wiring:
  - `layer.ts` — Singleton `controllerReady` via `createChromeController()`.
  - `agent-session.ts` — `createAgentSession()` and `layerPort()` adapter bridging `Session` to `LayerPort`.
  - `run-manager.ts` — `RunManager` managing runs, `#send()`, `#screenshotTab()`, `#compact()`, `#launch()`, `#reopen()`, `#agentTool()`, `#delete()`.
  - `thumbnail.ts` — `thumbnail()` creating JPEG thumbnails for UI display via `OffscreenCanvas`.
  - `analytics.ts` / `analytics-payload.ts` — Schema-validated anonymous PostHog counts (`isValidEvent`).
- **`src/store/`** — IndexedDB (`nanobrowser` v1 via `idb` in `src/store/db.ts`: `conversations`, `entries`, `runs`, `blobs`, `shortcuts`) and `chrome.storage.local` / `chrome.storage.session`.
- **`src/side-panel/`, `src/options/`, `src/ui/`** — React UI communicating with the worker via typed panel protocol (`src/ui/protocol.ts`).

---

## 2. Browser-Observation-to-Model-Request Data Flow

```text
Chrome Tab (DOM / AX Tree / Compositor)
  │
  ├─► captureTier1() [src/browser-control/core/perception/capture.ts]
  │     ├─ Accessibility.getFullAXTree (per frame session)
  │     ├─ DOM.describeNode (field facts for textbox/searchbox/combobox/spinbutton/listbox)
  │     ├─ DOMSnapshot.captureSnapshot (tier 2 layout, bounds, attrs, styles)
  │     └─ Page.getLayoutMetrics (viewport, scroll, deviceScale)
  │
  ├─► buildObservation() [src/browser-control/core/perception/observe.ts]
  │     ├─ stitchFrames() / buildFrameTree() [outline.ts]
  │     │    ├─ Existing masking: password/hidden/file, cc-/otp/password autocomplete & names, Luhn card numbers
  │     │    └─ Tracks observation.secrets for post-hoc maskSecrets()
  │     ├─ assignRefs() [refs.ts]
  │     └─ Builds Observation { url, title, header, body, notices, refs, tree, unplaced, secrets }
  │
  ├─► TOOL_HANDLERS (snapshot / find / read / screenshot) [src/browser-control/core/tools/observe.ts]
  │     └─ Session.call() [src/browser-control/core/controller.ts]
  │          ├─ maskSecrets(result, tab.secrets, MASK)
  │          ├─ untrusted(nonce, pageText, { site })
  │          ├─ defuseQuotes(result.text, boundary)
  │          └─ controller.audit() (with redactArgs)
  │
  ├─► layerPort(session, border) [src/extension/agent-session.ts]
  │     └─ Called by AgentLoop [src/agent/loop.ts]:
  │          ├─ firstTurn(): snapshot outline attached to user message via putEntry()
  │          ├─ storeHeader(): browserState() (tab title, URL, pending modal, changed URL) via writer.appHeader()
  │          ├─ #execute(): layer.call(tool, sent, signal)
  │          ├─ #handOver() / #promptDialog(): snapshot after user hands tab back
  │          └─ afterToolCall(): #screenshotImage() + #withThumb() + RESULT_CAP truncation
  │
  ├─► RunWriter [src/agent/records.ts] ─► IndexedDB `entries` [src/store/conversations.ts]
  │
  ├─► toModelMessages(branch, { vision, unverified }) [src/agent/context.ts]
  │     └─ Called by AgentLoop.prepareRequest(), runCompaction(), runShorten(), runChat()
  │
  └─► streamTurn() [src/llm/stream.ts] ─► Vercel AI SDK streamText() ─► External LLM Provider
```

### Existing Sources of Browser Data

| Data | Source File & Function | Mechanism |
|---|---|---|
| DOM / Text Content | `capture.ts: captureTier1()` + `outline.ts: buildFrameTree()` + `read.ts: renderContent()` | `Accessibility.getFullAXTree` + `DOMSnapshot.captureSnapshot` |
| Accessibility Tree | `capture.ts: captureTier1()` | CDP `Accessibility.getFullAXTree` per frame |
| Element Facts / Identifiers | `capture.ts: fieldFacts()`, `outline.ts: completeFieldFacts()` | `DOM.describeNode` + layout snapshot `attrs` (`tag`, `type`, `autocomplete`, `name`, `id`) |
| Element Geometry | `capture.ts: captureLayout()`, `tools/observe.ts: boxesOf()` | `DOMSnapshot.captureSnapshot` (`includeDOMRects: true`) + `topLevelQuad()` |
| Screenshots | `host/page-port.ts: PuppeteerPagePort.screenshot()`, `tools/observe.ts: screenshot()` | Raw CDP `Page.captureScreenshot` |
| URLs & Page Titles | `capture.ts: captureTier1()`, `header.ts: browserState()`, `controller.ts: #render()` | Main frame URL, `RootWebArea` AX name, `tabs` tool (`TabsData`) |
| Page Selections (Context Menu) | `run-manager.ts: #send()`, `agent/attachments.ts: attachmentParts()` | `selection` parts passed from panel context menu |

---

## 3. Every Discovered Model Egress Path

All outbound LLM requests pass through `src/llm/`:

1. **`AgentLoop.#stream()` (`src/agent/loop.ts:885`)** → `streamTurn()` (`src/llm/stream.ts:196`)
   - Primary agent loop egress: system prompt, `ModelMessage[]` (user messages, inlined outlines, selections, text attachments, `<browser-state>` headers, tool calls, tool results, screenshots, attached images), tool definitions.
2. **`summarise()` (`src/agent/compaction.ts:414`)** → `streamTurn()` (`src/llm/stream.ts:196`)
   - Compaction summary egress: builds plain-text `transcript(units)` containing `[user]`, `[agent]`, `[extension]`, `[agent calls ...]`, and `[result of ...]` (note: skips `appOwned.kind === 'header'`).
3. **`runChat()` (`src/agent/run.ts:94`)** → `streamTurn()` (`src/llm/stream.ts:196`)
   - Tool-less single-turn chat egress built via `toModelMessages()`.
4. **`testConnection()` (`src/llm/connection.ts:92, 110`)** → `streamTurn()` (`src/llm/stream.ts:196`)
   - Model probe from Settings/Welcome (`src/options/model-test.ts`). Contains only fixed probe prompts, no browser observations.
5. **`transcribeAudio()` (`src/llm/transcribe.ts:85`)** → Vercel AI SDK `transcribe()`
   - Called from `src/side-panel/App.tsx:81` for user microphone audio clips (no browser observations).
6. **`src/background/checks/llm-live.ts:24`** → `streamTurn()`
   - Developer check harness only.

**Key finding:** `streamTurn()` in `src/llm/stream.ts` is the single common egress funnel for every text/vision LLM call in the application. However, sanitizing only at `streamTurn()` is insufficient on its own because raw observations would already be written into IndexedDB conversation history, panel events, and compaction transcripts. Therefore, sanitization must happen **both**:
1. At the **observation / session boundary** (`layerPort()` in `src/extension/agent-session.ts` and `RunManager.#screenshotTab()`, plus `firstTurn()` / `storeHeader()` / `#inlineAttachments()` / `afterToolCall()` before `RunWriter` writes to IndexedDB), and
2. Enforced by an **egress gateway check** before `streamTurn()` (`src/agent/loop.ts`, `src/agent/compaction.ts`, `src/agent/run.ts`) using explicit TypeScript branded/validated types so raw or unvalidated payloads fail closed and cannot reach external providers.

---

## 4. Relevant History, Storage, and Secondary Data Paths

| Destination | File & Function | What Can Enter |
|---|---|---|
| IndexedDB `entries` | `src/agent/records.ts: RunWriter` (`userMessage`, `appHeader`, `intent`, `toolResult`, `message`) | Outlines (`firstTurn()`), `<browser-state>` titles/URLs, tool call args (may contain typed values if the model generated them), tool result text, **base64 screenshots** (`MessagePart` with `type: 'image'`), JPEG `thumb`, structured `storedResult` (`page.url`, `page.title`, `data`, `receipt`, `error`). |
| IndexedDB `entries` (direct) | `src/agent/loop.ts:456, 480` (`putEntry`) | Inlined outline from `firstTurn()`, inlined attachments & selections from `#inlineAttachments()`. |
| IndexedDB `entries` (reopen) | `src/extension/run-manager.ts:441-458` | Fresh `snapshot` text taken directly via `session.call('snapshot', ...)` after a worker restart during a hand-over! (Potential bypass of `layerPort()` if not wrapped!) |
| IndexedDB `blobs` | `src/extension/run-manager.ts:1105` (`#screenshotTab`) | User-triggered tab screenshot via `session.call('screenshot', ...)` stored as PNG blob and attached to the next message. (Potential bypass of `layerPort()` if not wrapped!) |
| IndexedDB `conversations` | `src/extension/run-manager.ts:859` | `title` derived from first user message / selection / filename. |
| IndexedDB `runs` | `src/agent/loop.ts:598`, `src/store/conversations.ts: putRun` | `pendingPrompt.answers.partialResult`, `debt` labels, `guards.recent` (tool args + outcome signatures). |
| Panel Events / UI | `src/agent/loop.ts:989` (`tool_execution_end`), `src/extension/journal.ts` | Tool result text, `storedResult`, screenshot `thumb` (JPEG data URL). |
| Markdown Export | `src/agent/export.ts: conversationMarkdown()` | User messages, quotes, assistant messages, first line of each tool result. |
| Console / Logs | `src/extension/layer.ts:49`, `src/extension/analytics.ts:90, 301` | Only controller epoch and analytics error objects (no page content observed). |
| Analytics (`POST /i/v0/e/`) | `src/extension/analytics.ts`, `src/extension/analytics-payload.ts` | Strictly schema-validated (`active_day`, `usage_day`) numeric counts and enums only; `COUNT_KEYS` allowlist rejects arbitrary strings or page data. Disabled in dev and autorun builds (`destinationOf()`). |
| Error Reporting | None | No Sentry/crash reporter present in repository. |
| Tool Output Caches | `tab.last` (`src/browser-control/core/tools/observe.ts:57`) | In-memory per-tab `Observation` (disposable, never sent over wire). `tab.secrets` holds masked raw strings in memory only for post-hoc `maskSecrets()`. |

---

## 5. Screenshot Capture and Serialization Path

1. **Trigger:**
   - Agent calls `screenshot` tool → `AgentLoop.#execute()` → `layerPort().call('screenshot', args)` → `border.around(tabId, run)` (hides glowing border) → `session.call('screenshot', args)`.
   - User clicks "Screenshot of this tab" → `RunManager.#screenshotTab()` (`src/extension/run-manager.ts:1079`) → creates ephemeral session → `session.call('screenshot', { tabId })` → stores PNG blob in IndexedDB `blobs`.
2. **Capture:** `screenshot()` (`src/browser-control/core/tools/observe.ts:223`)
   - Computes `scroll = scrollOffset(cdp)` and optional element `clip` using `topLevelQuad()`.
   - Calls `recentObservation(ctx)` to get the `Observation` (which determines `hiddenNodes(observation.tree)` + `observation.unplaced`).
   - Calls `attachment.page.screenshot({ fullPage, clip })` → raw CDP `Page.captureScreenshot` (`format: 'png'`, `captureBeyondViewport: true` when clipped/fullPage).
   - Computes `scale = shot.width / Math.max(1, cssWidth)`.
3. **Existing Redaction:** `blankBoxes()` (`src/browser-control/core/tools/labels.ts:45`)
   - Uses `OffscreenCanvas` in the service worker to paint solid `#9ca3af` rectangles (padded by 1 CSS px on each side) over `hiddenNodes` (masked fields/options and unseen iframes) and `observation.unplaced` iframes.
   - Fails closed if `OffscreenCanvas` is unavailable and there are boxes to hide, or if a masked node left the document between capture and `boxesOf()` (`inDocument()` check).
   - **Gap:** Existing `blankBoxes()` only masks fields flagged by `isSensitiveField()` (passwords, hidden, file, cc-/otp/password names, Luhn card numbers). It does **NOT** mask emails, phone numbers, PAN, Aadhaar, GSTIN, IFSC, UPI IDs, API keys, contenteditable PII, or visible text nodes containing PII, and it draws solid gray boxes without stable pseudonym labels.
4. **Optional Labels:** `drawLabels()` draws `[ref]` overlays when `args.labels` is true.
5. **Serialization:**
   - Returned as `{ data: { mimeType: 'image/png', base64, width, height, scale, origin } }`.
   - `AgentLoop.#screenshotImage()` extracts `{ data: base64, mediaType, note: PAGE_IMAGE_LINE }`.
   - `AgentLoop.#withThumb()` generates a JPEG thumbnail via `thumbnail()` (`src/extension/thumbnail.ts`) for UI display only.
   - `RunWriter.toolResult()` persists the full base64 PNG in IndexedDB `entries`.
   - `toModelMessages()` (`src/agent/context.ts`) attaches up to `KEEP_SCREENSHOTS` (3) newest screenshots into a `user` message after the reply's tool results.
   - `streamTurn()` sends them to the remote provider via Vercel AI SDK.

---

## 6. Action Execution Path

1. **Tool Dispatch:** `AgentLoop.#execute()` (`src/agent/loop.ts:1076`) → `layerPort().call(tool, args)` → `Session.call()` (`src/browser-control/core/controller.ts:686`).
2. **Validation & Locking:** Zod schema validation (`spec.args.safeParse`), tab resolution (`#resolveTab`), site policy (`checkTabSite`), modal check, per-tab lock (`controller.locks.run`).
3. **Element Identity & Resolution:** `resolveTarget()` (`src/browser-control/core/interaction/resolve.ts`) resolves `ref` or semantic target against `RefRegistry` + `KnownSet`, verifies same `loaderId` (document), resolves CDP `backendNodeId` to `objectId` in the probe's isolated world, and checks role/name print.
4. **Frame Identification:** Puppeteer reports frames via `PuppeteerFrameTopology` (`src/browser-control/host/frame-topology.ts`), including OOPIFs with their own CDP `sessionId`.
5. **Action Execution:**
   - Click / hover / scroll: `src/browser-control/core/tools/act.ts` → `waitForActionable()` → `preflightNavigation()` → `gateTarget()` → `dispatchClick()`.
   - Set / type / press: `src/browser-control/core/tools/text.ts` → `KeyGuard` / `dispatchClick()` / CDP input / value read-back.
   - Fill form: `src/browser-control/core/tools/fill.ts` → iterates `set()`, optionally `click(submit)`.
6. **Confirmation & Hand-over Gate:** `confirmGate()` (`src/browser-control/core/interaction/gate.ts:163`):
   - `handover: true` (agent sessions): secret fields (`isSecretField()`), payments (`pay`), access grants (`grant`), and `prompt` dialogs throw `USER_STEP` (no Approve button; handed to user via `HostPort.handover()`).
   - Writes (`submit`, `delete`, `upload`): asks `session.decideWrite()` (from `Permissions.decide()` based on Ask/Auto mode and site rules).
   - Audit entry logged with `redactArgs()` (replaces `set.value`, `type.text`, `fill_form.fields[].value`, `handle_dialog.promptText`, `expect.value` with length-only strings).

---

## 7. Best Integration Points for the CH-23 Privacy Layer

Following the repository's ESLint import rules (`eslint.config.js`), we should place the new local privacy layer in **`src/privacy/`** (pure TypeScript + browser-agnostic core, with optional canvas/OffscreenCanvas adapter for screenshot redaction; zero external LLM calls, zero Chrome global access in core modules).

Recommended integration points:

1. **In `src/privacy/` (new module):**
   - `types.ts` — Explicit branded contracts: `RawObservation`, `DetectedEntity`, `FieldSemantics`, `PseudonymToken`, `SanitizedObservation`, `SanitizedScreenshot`, `ModelBoundPayload`, `BoundingBox`, `PrivacyError`.
   - `detector.ts` — `RuleBasedDetector` (email, phone, Luhn card, PAN, Aadhaar-like with Verhoeff validation, GSTIN, IFSC, UPI, API keys/credentials) + `FieldSemanticAnalyzer` + `DetectorAdapter` interface + `DetectionFusion`.
   - `vault.ts` — Session-scoped `PseudonymVault` (canonical `[TYPE_N]` tokens, bidirectional local-only mapping, session reset, never serialized to models).
   - `dom-sanitizer.ts` — `DomSanitizer` handling UTF-16 Unicode offsets, text nodes, input/textarea values, password semantic-only masking, contenteditable, sensitive attributes, mutation detection (`captureVersion`/`domDigest`), shadow DOM/iframe/scroll/zoom/DPR metadata.
   - `screenshot-sanitizer.ts` — `ScreenshotSanitizer` mapping DOM CSS rects (accounting for scroll, origin, clip, zoom, DPR/scale) to opaque masked PNG rectangles with canonical pseudonym labels via `OffscreenCanvas` (or pluggable `ImageRedactor` adapter for tests), fail-closed when unavailable or unmappable.
   - `policy.ts` — `PrivacyPolicy` (entity action rules, fail-closed defaults, password semantic-only enforcement).
   - `audit.ts` — `PrivacyAudit` recording non-sensitive counts/categories/decisions (never raw values).
   - `gateway.ts` — `PrivacyLayer` orchestrator + `EgressGateway` validating outbound `ModelMessage[]`, `system`, `text`, tool results, URLs/titles, images, and rejecting raw/unvalidated payloads or canary leaks (fail closed).
   - `index.ts` — Public exports for `src/extension/`, `src/agent/`, and `src/llm/`.
2. **At observation capture boundary — `src/extension/agent-session.ts` (`layerPort`):**
   - Wrap every `session.call(...)` result (including `snapshot`, `find`, `read`, `screenshot`, `tabs`, action receipts/errors, `page.url`, `page.title`, `page.snapshot`) through the session's `PrivacyLayer` **before** returning to `AgentLoop`.
   - For `screenshot`, pass local DOM entity bounding boxes collected from the tab into `ScreenshotSanitizer` so opaque masking + canonical `[TYPE_N]` labels match the sanitized DOM text.
   - Wrap `tabs()` and `wrap()` (selections & text attachments) through the same session `PrivacyLayer`.
   - Keep `layerPort` backed by the same `PseudonymVault` for the entire conversation/session, and clear the vault when the session closes or resets.
3. **At bypass sites in `src/extension/run-manager.ts`:**
   - `#reopen()` (line 441): route the post-handover `snapshot` through the privacy layer before calling `writer.toolResult()`.
   - `#screenshotTab()` (line 1093): route user-triggered tab screenshots through the privacy layer before persisting to `blobs` / previewing.
   - `AgentLoop.#withThumb()`: receives only the already-sanitized screenshot returned by `layerPort`, ensuring even UI thumbnails contain opaque redactions.
4. **At `AgentLoop` (`src/agent/loop.ts`), `compaction.ts`, and `run.ts` — central `EgressGateway`:**
   - Before every `streamTurn()` call, validate outbound `ModelMessage[]` and `system` prompt through `EgressGateway.validateOutbound()`.
   - On any sanitization failure or egress validation failure, throw `PrivacyError` (containing no raw sensitive values) and block the external transmission (fail closed).
5. **In `src/browser-control/` (minimal, scoped read-only support):**
   - Existing `maskSecrets()` and `blankBoxes()` remain intact for the developer test panel and as defense-in-depth.
   - Add a small read-only helper/export if needed to inspect DOM text/field rects atomically with mutation detection (e.g., via `src/browser-control/index.ts` or probe) without changing browser-control invariants or breaking `src/browser-control` import rules.

---

## 8. Known Limitations and Potential Bypasses

1. **Cross-origin iframes (OOPIFs):** Chrome attaches OOPIF targets when Puppeteer tracks them, so `captureTier1` can capture allowed frames up to `FRAME_LIMITS` (20 frames, depth 5, >= 10×10 px, non-ad). Frames skipped or failed are marked `unseen` and blanked in screenshots, but their DOM content cannot be inspected by the detector. Frames blocked by browser policies (`chrome://`, Web Store, PDF viewer) are unsupported.
2. **Closed shadow DOM:** Accessible via CDP `Accessibility.getFullAXTree` and `DOMSnapshot.captureSnapshot`, but isolated-world `document.querySelectorAll` cannot traverse closed shadow roots.
3. **Non-DOM rendered PII:** Text rendered inside `<canvas>`, WebGL, raster `<img>` tags, inline `<svg>` paths, or embedded PDFs is not detected by M1's DOM-grounded detector. A pluggable `DetectorAdapter` and visual redactor interface are provided for future visual/OCR models (M2+).
4. **Existing `blankBoxes()` vs `ScreenshotSanitizer`:** In `src/browser-control/core/tools/observe.ts`, `blankBoxes()` relies on `OffscreenCanvas` (unavailable in Node.js Vitest without a polyfill/canvas adapter). Unit tests use a deterministic PNG pixel-level adapter (`pngjs`/raw PNG decoder or injected `ImageRedactor` — note no new npm dependency may be added without approval, so we can implement a minimal pure-TS PNG zlib/IDAT pixel redactor or use Node's built-in `zlib` in tests/adapters!).
5. **User-typed messages & attachments:** User messages typed directly into the chat composer are persisted verbatim by product design ("every message the user sent is kept in full"). If a user pastes PII into their prompt, `EgressGateway` must either sanitize/validate or be configured by `PrivacyPolicy` (we cover attachments/selections via `layerPort.wrap()` and validate outbound payloads in `EgressGateway`).
6. **Tool-call arguments in history:** If the remote model emits a tool call containing arbitrary strings, `RunWriter.intent()` and `assistant` message entries record them. `EgressGateway` only checks outbound requests and prevents raw browser observations from entering history.
7. **In-flight DOM mutation during screenshot:** Between `DOMSnapshot`/DOM collection and `Page.captureScreenshot`, a script may mutate or move a PII node. M1 detects DOM mutation via pre/post digest checks and fails closed (refuses to emit the screenshot) rather than passing through an unaligned image.
8. **Password field semantics:** `DOMSnapshot.captureSnapshot` and `Accessibility.getFullAXTree` must never trigger reading or storing raw password values. The privacy layer masks password inputs (`type="password"`, `autocomplete="current-password" | "new-password"`) solely from field semantics before value extraction.
9. **Page zoom & DPR:** Screenshot pixel coordinates can differ from CSS pixels due to `devicePixelRatio`, pinch/browser zoom, scrollbar width, and `captureBeyondViewport` clips. Coordinates must be computed from `shot.width / cssWidth` (matching `tools/observe.ts:257`) with frame/scroll offsets verified.
10. **Developer test panel & `llm-live.ts` check:** The test panel interacts directly with `Session` (local only, never calls an LLM). `src/background/checks/llm-live.ts` is a dev-only live probe outside the agent loop.
11. **Voice transcription (`transcribeAudio`):** Sends user-recorded audio directly to OpenAI/Gemini transcription APIs; unrelated to browser observations and outside M1 DOM/screenshot scope.
