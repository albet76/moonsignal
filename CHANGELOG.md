# Changelog

## 0.2.1

- Use opaque declarations for ten state and key types under MoonBit rc3.
  Their fields remain private and their public methods keep the same signatures.
- Pin the rc3 compiler in CI and test debug and release builds on Wasm,
  Wasm GC, JavaScript and Native across Linux, macOS and Windows.
- Include runnable installation instructions, example output and updated
  Wasm benchmark measurements. The message and snapshot formats are unchanged.

## 0.2.0

- Added PQXDH with FIPS 203 ML-KEM-1024, one-time and fallback prekeys, and
  authenticated integration with the existing session API.
- Added optional encrypted Double Ratchet headers and their snapshots.
- Added 60-digit Safety Numbers and version 2 scan payloads.
- Added Sender Keys group distribution, bounded out-of-order delivery and
  membership rotation.
- Added independent libsignal and OpenSSL checks for handshakes, ratchet
  frames, identity verification and group delivery, plus an ML-KEM vector.
- Added 200 classic delivery scenarios, 800 encrypted-header restart schedules,
  executable docs, protocol benchmarks and a 95% library coverage check.

## 0.1.0

- Initial XEdDSA, X3DH, Double Ratchet, versioned wire format and Sans-I/O
  sessions with snapshots and an Alice/Bob example.
