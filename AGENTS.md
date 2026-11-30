# AGENTS.md — MoonSignal

## Project
Pure MoonBit, zero-FFI, Sans-I/O implementation of the Signal Protocol stack:
XEdDSA, X3DH, PQXDH (X25519 + ML-KEM-1024), Double Ratchet (with optional header
encryption and bounded skipped-key cache), and Sender Keys group messaging.

## Toolchain rules
- Use the current MoonBit toolchain (`moon.mod` / `moon.pkg`).
- Never use `try?` (removed) or `derive(Show)` (deprecated). Use `#derive(Debug, Eq)`.
- Failable APIs use `T raise SignalError` (or package-local `suberror`), not `Result[T, E]`.
- Black-box tests (`*_test.mbt`) must qualify package symbols with `@pkg.`.
- Error-path tests must use `try ... catch { ... } noraise { _ => fail(...) }` with exhaustive `catch`.
- Before calling any dependency API (`moonbitstack/mooncrypt` or `cc06b/mooncry`),
  verify exact package paths and signatures via `moon ide doc '<query>'` or
  `pkg.generated.mbti`. Never guess API names.
- All core packages must compile and pass tests on ALL 4 targets:
  `native`, `wasm`, `wasm-gc`, `js`.

## Architecture & Security invariants
- Keep the entire library strictly Sans-I/O: no filesystem, clock, network, or
  implicit global RNG calls inside core packages (`crypto/`, `wire/`, `x3dh/`,
  `pqxdh/`, `ratchet/`, `group/`, `session/`, `sim/`). Pass `&CryptoRng` explicitly.
- Isolate all third-party crypto dependency calls inside `crypto/` so upper layers
  depend only on `crypto/`.
- Always verify MAC / AEAD tags in constant time (`ct_eq`) BEFORE unpadding or
  mutating any protocol state.
- `decrypt` MUST be atomic: any authentication, padding, or format failure must
  leave `RatchetState` / `SenderKeyState` completely unchanged.
- Enforce `MAX_SKIP` and `MAX_STORED_SKIPPED_KEYS` bounds to prevent memory DoS;
  delete each skipped message key immediately upon successful decryption.
- Use Encrypt-then-MAC (AES-256-CBC + PKCS#7 + HMAC-SHA-256) or AEAD exactly as
  specified by the Signal Protocol Specifications; include associated data (AD)
  and headers in authentication.

## Every task must end with
```bash
moon check --deny-warn --target all
moon test --target all
moon fmt
moon info
```
All four commands must pass with zero warnings. Then output a concise summary and
suggested Conventional Commit message. Do not commit or push automatically.

## Scope & Licensing discipline
- Only modify packages specified in the current task.
- Write tests first: split happy-path/spec-vector tests (`*_test.mbt`) and
  error/adversarial tests (`*_invalid_test.mbt`).
- NEVER copy, port line-by-line, or embed code from `signalapp/libsignal`
  (AGPL-3.0). Implement strictly from the public Signal Protocol Specifications,
  RFC 7748, RFC 5869, and NIST FIPS 203.
- Document provenance for every external test vector in `testdata/vectors/SOURCES.md`.
