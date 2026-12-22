# Contributing to Ingridge Kern

1. Preserve the strict MIT / GPL-2.0-only directory boundary documented in [LICENSING_BOUNDARY.md](LICENSING_BOUNDARY.md).
2. Keep all `core/crates/*` at `0` external crates and `#![forbid(unsafe_code)]` on public APIs.
3. Never convert `EXPLICIT_UNKNOWN` states into `PASS` without primary evidence, and never substitute simulator or cross-architecture results for live hardware evidence.
