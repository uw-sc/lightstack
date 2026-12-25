# Specification Quality Checklist: SPEC-039 Block Storage per OpenStack release, and reader enforcement

**Purpose**: Validate specification completeness and quality before proceeding to planning
**Created**: 2026-12-18
**Feature**: [spec.md](../spec.md)

## Content Quality

- [x] No implementation details (languages, frameworks, APIs)
- [x] Focused on user value and business needs
- [x] Written for non-technical stakeholders
- [x] All mandatory sections completed

## Requirement Completeness

- [x] No [NEEDS CLARIFICATION] markers remain
- [x] Requirements are testable and unambiguous
- [x] Success criteria are measurable
- [x] Success criteria are technology-agnostic (no implementation details)
- [x] All acceptance scenarios are defined
- [x] Edge cases are identified
- [x] Scope is clearly bounded
- [x] Dependencies and assumptions identified

## Feature Readiness

- [x] All functional requirements have clear acceptance criteria
- [x] User scenarios cover primary flows
- [x] Feature meets measurable outcomes defined in Success Criteria
- [x] No implementation details leak into specification

## Notes

- The product *is* an OpenStack API, so HTTP paths, status codes, upstream policy rule names and
  source file references are the requirement and its evidence, as in SPEC-036–038; they are not
  implementation choices. No Go type, package layout or storage design is prescribed beyond the
  ticket's own "one shared check beside `common.HasRole`".
- Route counts derived by command: Block Storage 143 (`RegisterRoutes`, per family 2/25/26/26/11/12/5/6/6/16/8),
  Compute 77 + 34 actions, Network 104 user routes, Image 51 / 48 + 2, Identity 66 / 65 + 1 (`actual` / `previous`).
- Both clarifications answered 2026-12-18 (Q1 A, Q2 A); the third candidate (Lightstack-only Block Storage paths) was
  settled by SPEC-038's precedent and recorded under Assumptions.
- Post-plan decisions 2026-12-21: R15 enforce the Network member rules (FR-017b, register entry 9,
  constitution v2.2.0); `all_tenants` refused `403`; the three Identity rows as upstream.
- Added 2026-12-21 from a Cinder finding: FR-015a (a create whose own undo fails is completed by
  the same process's sweep), research R16; Article II limit 4 as refined on SPEC-038.
- Analysis fixes 2026-12-21: the check model (R3: `Persona` × `Match` bit set, `Rule{Checks,
  Deprecated, Hide, Show}`, `Target`, `Forbidden`/`NotFound` renderers) replaces the eight named
  personas; FR-013a (action-route `400`s); FR-020 adds both backends and Horizon; SC-003 names FR-017a.
- Implementation 2026-12-23: route counts re-derived from the final engines (T094) — Block Storage
  135 routes (75 flat, 60 project-scoped) and 15 served action keys, Compute 77 routes and 33 served
  server actions (`os-resetNetwork` removed), Network 104, Image 53 (`actual`) / 50 (`previous`),
  Identity 67 / 66. Decisions recorded under T059, T065, T074, T085 and after T090 in tasks.md;
  T096 found and fixed one regression (auto-allocated topology naming a non-UUID project).
