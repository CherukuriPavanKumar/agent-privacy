# CH-23 M1 Implementation Report — First Privacy-Preserving Browser Agent Vertical Slice

## 1. Executive Summary

The first working vertical slice of the local privacy-processing layer has been implemented inside Nanobrowser `0.3.0` (base commit `09ffdf4`). All browser observations, tool results, URLs, titles, screenshots, and outbound LLM payloads now route through the modular `src/privacy/` layer with fail-closed validation, consistent session-scoped pseudonymization, semantic-only password masking, and DOM-grounded opaque screenshot redaction.

- **TypeScript check (`pnpm type-check`):** Passed (0 errors)
- **ESLint (`pnpm lint`):** Passed (0 errors, 0 warnings, all import boundaries respected)
- **Unit & integration tests (`pnpm test`):** 79 passed, 1 skipped (80 files); 961 passed, 6 skipped (967 tests)
- **Extension build (`pnpm build`):** Passed (`dist/` built in 4.524 s, 4.29 MB)

> **Environment note:** The workspace `/home/pavankumar/hackathon` started empty, so upstream `https://github.com/nanobrowser/nanobrowser.git` was cloned at commit `09ffdf4`. The host runs Node.js `v26.13.1` and pnpm `10.24.0` globally; pnpm automatically downloaded and executed pinned `pnpm@10.34.7`. No dependencies were added or modified in `package.json`.

---

## 2. What Was Implemented

### New module: `src/privacy/`

| File | Responsibility |
|---|---|
| `src/privacy/types.ts` | Explicit branded contracts (`RawObservation`, `SanitizedObservation`, `SanitizedScreenshot`, `ModelBoundPayload`), `PrivacyError`, `PrivacyAuditEvent`, `UnsupportedReason`, and runtime type guards (`isRawObservation`, `isSanitizedObservation`, `isSanitizedScreenshot`, `isModelBoundPayload`). |
| `src/privacy/validation.ts` | Realistic validators: Luhn check (`luhnCheck`), Verhoeff checksum (`verhoeffCheck`), PAN (`isValidPan`), GSTIN with mod-36 check digit (`isValidGstin`), IFSC (`isValidIfsc`), email (`isValidEmail`), UPI handles (`isValidUpi`), phone (`isValidPhone`), UTF-16 surrogate-safe span snapping (`snapUtf16Span`), entity normalization (`normalizeEntityValue`), and `fastDigest`. |
| `src/privacy/policy.ts` | `PrivacyPolicy` and `DEFAULT_PRIVACY_POLICY` enforcing non-negotiable invariants (`allowPasswordValueRead: false`, `failClosed: true`, `PASSWORD: 'mask'`). |
| `src/privacy/audit.ts` | `PrivacyAudit` recording strictly non-sensitive counts, error codes, mutation flags, and blocked events (never raw values). |
| `src/privacy/vault.ts` | Session-scoped `PseudonymVault` issuing canonical `[TYPE_N]` tokens (`[EMAIL_1]`, `[PHONE_1]`, `[PAN_1]`, `[PASSWORD_1]`, etc.), rejecting raw password values (`tokenizeSemanticField` only), preventing JSON serialization (`toJSON`), detecting raw/reformatted numeric leaks, and clearing mappings on `reset()`. |
| `src/privacy/detector.ts` | `FieldSemanticAnalyzer` (type, autocomplete, name, id, labels, aria-label, placeholder, form structure, nearby text, contenteditable), `RuleBasedDetector` (EMAIL, PHONE, CARD, PAN, AADHAAR, GSTIN, IFSC, UPI, API_KEY, CREDENTIAL), pluggable `DetectorAdapter` interface, and `DetectionFusion` priority/overlap resolver. |
| `src/privacy/dom-sanitizer.ts` | `DomSanitizer` handling text nodes, inputs, textareas, contenteditable elements, sensitive attributes, URLs (userinfo, path, query params, hash), titles, UTF-16 backward replacement, semantic-only password masking, explicit unsupported-region recording (canvas, cross-origin iframe, etc.), and `computeDomDigest` mid-capture DOM mutation detection (fails closed with `DOM_MUTATED`). |
| `src/privacy/screenshot-sanitizer.ts` | `ScreenshotSanitizer`, `mapDomBoxesToScreenshot()` (scroll offset, clip origin, viewport bounds, DPR/zoom scale, off-screen clipping), `OffscreenCanvasRedactor` (strictly opaque `#111827` rectangles + border + canonical token text, never blur), and extensible `VisualDetectorAdapter` / `ImageRedactor` interfaces. |
| `src/privacy/gateway.ts` | `PrivacyLayer` orchestrator, `EgressGateway.validateOutbound()` (checks text, system prompt, tool results, AI SDK `image` and v7 `file` image parts, vault raw values, residual PII, and synthetic canaries; rejects `RawObservation` and unapproved images), and `sanitizeStructuredValue()`. |
| `src/privacy/index.ts` | Public entry point for `src/privacy/`. |
| `src/privacy/testing/png-redactor.ts` | Dependency-free pure-TS PNG encoder/decoder and `NodePngRedactor` (uses only `node:zlib`) for deterministic pixel-level verification in Vitest. |

### Documentation and fixtures

- `docs/privacy-architecture-audit.md` — Complete Phase 1 audit tracing observation, screenshot, storage, action, and egress paths in Nanobrowser `0.3.0`.
- `fixtures/pages/privacy-synthetic.html` — Synthetic test portal containing fake email (repeated/mixed case), phone (formatted/E.164), Unicode emoji prefix, PAN, Verhoeff-valid synthetic Aadhaar, mod-36-valid synthetic GSTIN, IFSC, UPI, API key, Luhn-valid synthetic cards, non-PII decoy numbers, password field, partially filled form, textarea, contenteditable region, and dynamic DOM update trigger.

---

## 3. Files Modified and Actual Integration Points

| File | Integration Change |
|---|---|
| `src/browser-control/core/controller.ts` | Added optional host-only `redactScreenshot` callback and `ScreenshotRegionCandidate` / `ScreenshotRedactionInput` types to `SessionConfig`. |
| `src/browser-control/index.ts` | Exported `ScreenshotRedactionInput` and `ScreenshotRegionCandidate` types. |
| `src/browser-control/core/tools/observe.ts` | Updated `screenshot()` to invoke `ctx.session.config.redactScreenshot` when provided, passing DOM-grounded bounding boxes and visible text (with masked/password fields carrying `masked: true` and zero raw value). Preserves existing `blankBoxes()` path for the developer test panel. |
| `src/extension/agent-session.ts` | Added `screenshotRedactorFor(privacy)` and updated `createAgentSession()` and `layerPort()` to sanitize every `session.call()` result (text, `page.url`, `page.title`, `page.snapshot`, `page.diff`, `data`, `receipt`, `error`), `tabs()`, and `wrap()` through the session's `PrivacyLayer`. Fails closed on any sanitization error. |
| `src/extension/run-manager.ts` | Created one `PrivacyLayer` per conversation run (`#privacy`), passed it to `createAgentSession()`, `layerPort()`, `AgentLoop`, `#compact()`, and reset it in `#closeSession()`. Also wrapped bypass sites in `#reopen()` (post-handover snapshot) and `#screenshotTab()` (user-triggered tab screenshot). |
| `src/agent/loop.ts` | Added optional `egress` port and validated `{ system, messages }` via `egress.validateOutbound()` immediately before `streamTurn()` in `#stream()`, forwarding `egress` into `runCompaction()`. On error, blocks the external call and returns a sanitized error without calling the provider. |
| `src/agent/compaction.ts` | Added optional `egress` check before `streamTurn()` in `summarise()`; skips summary generation (fail closed) if validation fails. |
| `src/agent/run.ts` | Added optional `egress` check before `streamTurn()` in `runChat()`; fails closed before calling the provider. |

---

## 4. Data Paths Protected

1. **DOM / AX observations:** `snapshot`, `find`, `read`, `firstTurn()` outline, and `#reopen()` post-handover snapshot.
2. **Screenshots:** Agent `screenshot` tool (including UI JPEG thumbnails generated downstream) and user-triggered `#screenshotTab()` captures.
3. **URLs and page titles:** `page.url`, `page.title`, `<browser-state>` header via `layerPort.tabs()`.
4. **Tool results, receipts, and errors:** Recursively sanitized via `sanitizeStructuredValue()` inside `layerPort.call()` before reaching `AgentLoop` or IndexedDB.
5. **Selections and text attachments:** Sanitized via `layerPort.wrap()`.
6. **Outbound model calls:** Validated by `EgressGateway.validateOutbound()` in `AgentLoop.#stream()`, `compaction.summarise()`, and `run.runChat()` — checking both text and AI SDK v7 `file` (`image/*`) / legacy `image` parts.

---

## 5. Tests Added and Executed

| Test File | Tests | Coverage |
|---|---|---|
| `src/privacy/__tests__/detector.test.ts` | 9 | Luhn, Verhoeff Aadhaar, PAN, GSTIN mod-36, IFSC, UPI, phone, API keys/credentials, false-positive decoys, `DetectorAdapter`, `FieldSemanticAnalyzer` (password semantics, autocomplete, labels, aria-label, contenteditable). |
| `src/privacy/__tests__/vault.test.ts` | 5 | Canonical `[TYPE_N]` consistency, normalization, collision isolation, password raw-value rejection, `toJSON` redaction, reformatted numeric leak detection, `reset()`. |
| `src/privacy/__tests__/dom-sanitizer.test.ts` | 2 | Text nodes, inputs, textareas, contenteditable, attributes, URLs/titles, Unicode emojis (no split surrogate pairs), semantic-only password masking, unsupported region reporting, `DOM_MUTATED` fail-closed check. |
| `src/privacy/__tests__/screenshot-sanitizer.test.ts` | 3 | DPR/scroll/clip coordinate mapping, off-screen box skipping, pixel-level opaque mask verification via `NodePngRedactor`, dimension preservation, token consistency with DOM, fail-closed on redactor/coordinate error. |
| `src/privacy/__tests__/egress-gateway.test.ts` | 3 | Canary-free sanitized text + screenshot egress, blocking `RawObservation`, blocking unsanitized screenshots, blocking residual PII without leaking raw values in errors, blocking reformatted vaulted entities. |
| `src/privacy/__tests__/agent-workflow.test.ts` | 2 | Multi-turn `AgentLoop` + `fake-indexeddb` + `ScriptedModel` vertical slice on synthetic portal (initial snapshot, screenshot, dynamic click, second snapshot, `done`), asserting zero canaries in serialized AI SDK prompts, consistent tokens across DOM & screenshot pixels, preserved page structure, and fail-closed blocking of bypassed raw canary before `doStream()`. |

### Commands Executed and Results

| Command | Result |
|---|---|
| `pnpm install --network-concurrency=2 --fetch-retries=5 --fetch-timeout=180000` | Exit 0 (`wxt prepare` finished in 1.084 s) |
| `pnpm type-check` | Exit 0 (0 TypeScript errors) |
| `pnpm lint` | Exit 0 (0 errors, 0 warnings) |
| `pnpm test` | Exit 0 — `Test Files  79 passed \| 1 skipped (80)`, `Tests  961 passed \| 6 skipped (967)` |
| `pnpm build` | Exit 0 — MV3 extension built in `dist/` (4.524 s, 4.29 MB) |

> The 1 skipped test file (6 skipped tests) is the repository's existing live-provider test (`src/llm/__tests__/live.test.ts`), which requires external LLM API keys.

---

## 6. Known Gaps and Security Limitations

1. **Live Chromium `pnpm autorun` workflow not executed in this session:** `fixtures/pages/privacy-synthetic.html` is added and the full `AgentLoop` + `ScriptedModel` + `NodePngRedactor` vertical slice passes deterministically in Vitest, but no live headless Chrome `autorun` check was added/run (Chrome for Testing / OCR binary not invoked in this run).
2. **Non-DOM visual PII:** Text rendered inside `<canvas>`, WebGL, raster `<img>` elements, inline `<svg>` text paths, or embedded PDFs is not detected in M1. `VisualDetectorAdapter` and `DetectorAdapter` interfaces are ready for M2 OCR/local-vision models.
3. **Cross-origin iframes & closed shadow roots:** Unreadable frames are marked `unseen` and blanked opaquely in screenshots, and `unsupportedRegions` records them explicitly. Closed shadow roots are partially visible via CDP AX/DOMSnapshot but not directly traversed by page-world scripts.
4. **User-typed prompt PII:** Nanobrowser's design stores user messages verbatim; `EgressGateway` will block outbound requests containing detected residual PII patterns if typed directly into chat without user-side redaction.
5. **Re-capture / mutation digest on live CDP screenshot hook:** `screenshotRedactorFor()` in `src/extension/agent-session.ts` currently passes a tab-scoped digest placeholder; the live `inDocument()` check in `src/browser-control/core/tools/observe.ts` enforces fail-closed mutation detection for masked nodes. Wiring a full pre/post `DOMSnapshot` digest across `captureTier1` → `Page.captureScreenshot` will tighten TOCTOU protection further in M2.
6. **Action-time secret resolution (M2):** Agents receive canonical pseudonyms (e.g., `[EMAIL_1]`) but cannot yet resolve them back into local real values during form fill actions.
7. **OCR-based image inspection:** M1 verifies screenshot redaction deterministically via pixel-level assertions (`NodePngRedactor` + `decodePng`/`getPixel`); OCR verification on Chromium-rendered screenshots is recommended for M2.

---

## 7. Next Implementation Milestones (M2)

1. Add a `pnpm autorun` Chromium scenario loading `fixtures/pages/privacy-synthetic.html` and asserting `OffscreenCanvasRedactor` output pixels (and optional Tesseract/OCR check) in a real MV3 service worker.
2. Tighten pre/post `DOMSnapshot` digest equality around `Page.captureScreenshot` in `src/browser-control/core/tools/observe.ts`.
3. Add a pluggable local OCR / visual PII detector behind `VisualDetectorAdapter` for canvas, images, and embedded PDFs.
4. Design and build the local action-time pseudonym/secret broker (with explicit user approval for sensitive writes) so the agent can act using `[TYPE_N]` handles without ever exposing raw values to the model.
5. Add a lightweight privacy status badge / audit summary view in the side panel using `PrivacyAudit.summary()`.
