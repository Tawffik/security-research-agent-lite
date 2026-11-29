# Changelog

Newest first. These entries come from this repository's own commit history, collected on 2026-11-29 so the repo can be picked up without the original context. Add new entries at the top as work lands.

## 2026-09-27
- feat: browser email/password login → sessions A/B (Playwright; optional MailSlurp email)
- feat: live HTTP mode — AUTHORIZED + session secrets + recon path (no synthetic)
- feat: finish browser boundary — MCP provider + factory + Playwright/MCP wiring
- chore: GHA runners ubuntu-24.04 (align with BBCI Ubuntu 24 line)
- fix: BBCI path hardening — compose recon, host normalize, analysis auto-scope
- fix: BBCI artifact zip download — strip Authorization on redirect (http_401)

## 2026-09-26
- feat: fetch BugBountyCI Actions artifact → discover recon → research
- fix: import BolaLocalServer via agent_lite.http_lab (default CI collection)
- fix: import synthetic lab via agent_lite.browser (GHA ModuleNotFoundError)
- feat: optional Playwright provider + isolated browser_lab GHA workflow
- feat: FakeAuthBrowser + orchestrator browser path; capability detection
- fix: wire real MailSlurp/Temp into AuthOrchestrator (no mock OTP inject)
- feat: MailSlurp + Temp mailbox providers; fail-closed auth profiles
- feat: authenticated identity layer — mailbox/OTP/session mocks + two-user BOLA labs
- feat: mobile GHA runtime — recon engagement map, OpenRouter free model router
- feat: LLM provider + skill set + analysis workflow for usable Lite runs
- docs+context: BBCI recon drop-in path; carry hosts/observations in TargetContext
- feat: BBCI recon adapter fidelity + fixture through BOLA pipeline
- feat: research episode, skill registry, richer report — Lite loop complete
- feat: BrowserSessionProvider boundary + mock (no real MCP)
- docs+cli: T4 live runbook and engagement mode (dry-run safe)
- feat: run_from_engagement — single path adapter → run_http → BOLA loop
- feat: PortSwigger adapter over HttpExecutor (fail-closed, no live default)
- test(t3): adversarial HTTP observations harden pipeline safety
- feat: ResearchPipeline.run_http — real HTTP observations into BOLA loop
- feat: bounded HTTP executor boundary for Real HTTP BOLA milestone
- fix: evidence-driven BOLA path without pre-known lab verdicts
- feat: initialize security-research-agent-lite vertical slice

