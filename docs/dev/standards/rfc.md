# Request for Comments (RFC) Standards

This document defines the process for authoring, reviewing, and ratifying Request for Comments (RFC) proposals in Sigil.

---

## 1. When to Author an RFC

While an **ADR** records an accepted architectural decision and its negative knowledge, an **RFC** is an upfront exploratory proposal used during early deliberation when:
- The problem space has multiple competing technical or cryptographic solutions with divergent trade-offs.
- The proposed change spans multiple workspace crates or security-critical subsystem boundaries.
- Cross-component alignment (e.g., between `sigil-pam`, `sigil-vault`, `sigil-ipc`, and `xdg-desktop-portal-atrium`) is required before investing in proof-of-concept or implementation code.

### Use or Skip RFC

| Situation | Decision | Rationale |
| :--- | :--- | :--- |
| **Localized implementation detail** | **Skip RFC** | Operates inside existing boundaries; a PR discussion suffices. |
| **Incremental architecture adjustment** | **Skip RFC** | Propose directly via a draft ADR. |
| **Cross-subsystem paradigm shift** | **Use RFC** | Multiple stakeholders, competing trade-offs, broad blast radius. |
| **Breaking public API, wire protocol, vault format, or dependency-policy redesign** | **Use RFC** | Broad consumer feedback and migration planning required. |

---

## 2. RFC Lifecycle

```text
  [ draft ] ──► [ under_review ] ──► [ accepted ] ──► Distill into ADR
                     │
                     └──► [ withdrawn ]
```

1. **draft**: Initial proposal drafted by the author.
2. **under_review**: Open for formal review and architectural deliberation.
3. **accepted**: Consensus reached; must be distilled into a binding ADR under `docs/adr/`.
4. **withdrawn**: Proposal abandoned; retained in-place for historical forensic review.

RFCs evolve in-place through frontmatter transitions without moving into an `archive/` subfolder.

### Frontmatter Schema

```yaml
---
id: RFC-NNNN
title: "[Title of Proposal]"
status: draft # [draft | under_review | accepted | withdrawn]
date: YYYY-MM-DD
author: "[Name / GitHub handle]"
target_adr: null # e.g., ADR-0008 (set when accepted)
withdrawn_reason: null # documented when withdrawn
---
```

---

## 3. RFC Structure

An effective RFC must address:

1. **Motivation & Problem Statement**: What security, architectural, or desktop integration issue requires this change?
2. **Detailed Design**: Proposed interfaces, cryptographic mechanisms, wire messages, data models, and concurrency or teardown semantics.
3. **Security Analysis & Threat Model**: How does the design impact memory safety, dumpability, privilege boundaries, key residency, or failure modes?
4. **Migration & Backward Compatibility**: How do existing on-disk vaults, key slots, or downstream client integrations transition smoothly?
5. **Unresolved Questions**: Known unknowns explicitly listed for reviewer deliberation.

---

## 4. Normative Rules

- **Speculative Isolation**: In-flight RFCs are proposals, not ratified system truth. Implementations and AI assistants must never treat an unratified RFC design as an active pattern.
- **Terminal Closure Mandate**: RFCs must reach a decisive terminal outcome (`accepted` or `withdrawn`). Abandoned, indefinite "zombie RFCs" are prohibited.
- **Distillation into ADR**: When consensus is reached, the ratified decisions, invariants, and negative knowledge must be distilled into a binding ADR under `docs/adr/`. The RFC is then linked from that ADR as its historical proposal.
