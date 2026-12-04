# Implementation plan

Start from the empty workspace with Python 3.12 on ARM64. Ship one installable terminal application. Work in vertical slices so analysts can reproduce the whole flow with synthetic inputs.

| Phase | Implementation | Acceptance check |
|---|---|---|
| 0–1 | Scope, package, settings, migration, offline diagnostics | Locked install, CLI help, repeatable database initialization |
| 2 | Imports, normalized URL identity, bounded HTTP and resumable jobs | Failed URLs isolated, every outgoing request scoped and budgeted |
| 3 | Extraction, versioned indicators, negative context, baseline comparison | Scores trace to quoted text, single keywords never establish a finding |
| 4 | Pluggable candidate sources | Re-import preserves attribution and avoids duplicate work |
| 5 | Optional structured AI opinions | Redacted evidence, bounded spend, fallback and offline mock |
| 6 | Local evidence, manual review and export | Only verified findings enter final reports |
| 7 | Offline regression, synthetic evaluation and local benchmark | Record actual measurements and remaining limitations |
| 8 | Operator and competition documentation | Clean installation and offline walkthrough |

Competition-specific behavior follows the organizer's published manual form and duplicate rules. Development and tests use fictional data only. [Rules](https://imphnen.dev/hackaton-anti-judol/info)
