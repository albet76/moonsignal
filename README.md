# MoonSignal

MoonSignal is a pure MoonBit, Sans-I/O library for Signal-inspired encrypted
sessions. It supports XEdDSA, X3DH, PQXDH with ML-KEM-1024, Double Ratchet with
optional encrypted headers, Safety Numbers, and Sender Keys group messaging.
The core runs on Native, Wasm, Wasm GC, and JavaScript.

## Install

From the root of an existing MoonBit module, install
[MoonSignal from Mooncakes](https://mooncakes.io/docs/albet76/moonsignal).

```sh
moon add albet76/moonsignal@0.2.1
```

Import `albet76/moonsignal` for the session API. The
[executable guide](README.mbt.md) includes the exact `moon.pkg` imports and
four tests you can run in your own module.

| Task | API | What to check |
| --- | --- | --- |
| Deliver a first message offline | `Session::start`, `Session::accept` | Bob accepts Alice's first message using his prekeys. |
| Resume a hybrid session | `Session::start_pq`, `Session::restore` | A delayed message still decrypts after restoration. |
| Protect headers and check identity | `HeaderRatchet`, `SafetyNumber` | The header authenticates and the peers' fingerprints agree. |
| Update group membership | `Sender::rotate`, `Receiver::install` | Only retained members receive the new sender key. |

## Run the examples

From a clone of this repository, check the compiler and fetch the dependencies.
CI uses `moonc 1.0.0-rc3+59b6157b9`.

```sh
moon version --all
moon update
```

### Exchange messages and restore a session

```sh
moon run examples/alice_bob_chat
```

```text
X3DH 4-DH handshake complete. Bob received Alice's first message.
Bob decrypted messages 2 and 1 in that order.
Bob rejected replay of message 1.
Alice decrypted Bob's reply after Bob restored his session.
```

### Rotate a key when a member leaves

```sh
moon run examples/group_sender_keys
```

```text
Alice distributed a sender key over separate encrypted sessions to Bob and Carol.
Bob decrypted group messages 2 and 1 in that order. Carol also received message 2.
Alice rotated the sender key after Carol left. Bob decrypted the new message.
Carol's old sender-key state rejected the new epoch.
```

## Integrate

- Inject a cryptographically secure `CryptoRng` and supply each peer's trusted
  identity. Examples and tests use deterministic generators for reproduction.
- Keep prekey consumption and accepted session state in the same durable
  transaction. For classic X3DH and PQXDH with only reusable prekeys, retain
  initial-message replay records if the receiver may discard the session.
- Treat snapshots as live private keys. Persist them in authenticated,
  rollback-safe storage. Garbage-collected backends can retain copies of key
  material. Applications supply storage, transport, and membership authority.
- Use `HeaderRatchet` when peers have agreed on the mode before initialization.
  Group receivers use an authenticated distribution from each sender. On
  membership changes, advance the sender epoch and distribute it only to
  retained members. Retired epochs are discarded on install.

## Scope and verification

The library uses MoonSignal wire frames and KDF labels. Sender Keys messages
also carry MoonSignal's authenticated payload framing. PQXDH uses the
FIPS 203 ML-KEM-1024 profile. These choices limit transport interoperability
to peers using the same MoonSignal profile. Safety Number display and scan
bytes are compared with Signal's official implementation.

### Reproduce the checks

The [Linux, macOS and Windows jobs](https://github.com/albet76/moonsignal/actions/workflows/check.yml)
build all four backends and run the suite in debug and release modes. To run
the same checks locally, install Node.js for JavaScript and a C compiler for
Native. On Windows, use an x64 developer shell with MSVC configured.

```sh
moon check --deny-warn --target all
moon build --deny-warn --target all
moon test --deny-warn --target all
moon test --release --deny-warn --target all
```

[BENCHMARKS.md](BENCHMARKS.md) lists the five Wasm benchmarks and their inputs.
The suite includes 1,000 deterministic delivery scenarios in two tests. The first runs
200 seeded scripts with loss, reordered packets, replays and changed tags.
The second reorders 12 encrypted-header messages in 800 distinct ways, restarts
the receiver between deliveries and compares its final snapshot with in-order
delivery. Every possible restart position between messages is exercised.

Run these commands from a checkout to reproduce the Wasm GC coverage report
and the independent comparisons. The latter require Node.js 24 with ML-KEM
support and use the locked dependencies under `tools/oracle`.

```sh
moon test --target wasm-gc --deny-warn --enable-coverage
moon coverage report -f full_summary
npm ci --prefix tools/oracle --ignore-scripts
npm test --prefix tools/oracle
```

The Linux job requires at least 95% of instrumented points across the eight
library packages combined. It checks for missing source files and reports
the numerator and denominator in the job summary. The raw MoonBit total
also includes the separately executed examples and oracle binaries.

| Comparison | Independent check |
| --- | --- |
| Signatures and Safety Numbers | Official libsignal checks both XEdDSA fixtures and matches the display and binary scan results. |
| X3DH and PQXDH | For two classic and four hybrid configurations, libsignal performs X25519 and Node/OpenSSL handles ML-KEM decapsulation and HKDF. The oracle compares identity bytes and derived secret digests. |
| Ratchet frames | Node/OpenSSL independently reconstructs ten consecutive MoonSignal frames, including ciphertext, counters and tags. |
| Sender Keys | The official implementation and MoonSignal agree on delivery order, plaintexts and membership outcomes after rotation. |

See the [test vector sources](testdata/vectors/SOURCES.md) for fixed inputs
and the scope of each comparison.

XEdDSA signing currently uses variable-time BigInt arithmetic. The library is
intended for evaluation and integration work. Production use requires hardened
signing and an independent security review.

## License and references

MoonSignal is Apache-2.0 and implements the published specifications for
[XEdDSA](https://signal.org/docs/specifications/xeddsa/),
[X3DH](https://signal.org/docs/specifications/x3dh/),
[PQXDH](https://signal.org/docs/specifications/pqxdh/) and
[Double Ratchet](https://signal.org/docs/specifications/doubleratchet/).
The separate Oracle uses the official [libsignal](https://github.com/signalapp/libsignal)
package under AGPL-3.0. MoonSignal retains its own implementation, and the
published MoonBit module has no libsignal runtime dependency. See [NOTICE](NOTICE).
