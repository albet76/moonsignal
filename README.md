# MoonSignal

MoonSignal is a pure MoonBit, Sans-I/O library for Signal-inspired encrypted
sessions. It supports XEdDSA, X3DH, PQXDH with ML-KEM-1024, Double Ratchet with
optional encrypted headers, Safety Numbers, and Sender Keys group messaging.
The core runs on Native, Wasm, Wasm GC, and JavaScript.

## Install

Once version 0.2.0 is on Mooncakes, add it to your MoonBit project.

```sh
moon add albet76/moonsignal@0.2.0
```

For an unpublished checkout, add the library and your consumer to a local
MoonBit workspace. Import `albet76/moonsignal` for the session API and the
`pqxdh`, `ratchet`, `wire`, and `group` packages for lower-level APIs.
[MoonBit local dependencies](https://docs.moonbitlang.com/en/stable/toolchain/moon/module.html)

## Run the examples

Run these commands from a clone of the repository.

```sh
moon update
moon run examples/alice_bob_chat
moon run examples/group_sender_keys
moon test --target all
```

The first example starts a session, delivers two messages out of order, rejects
a replay, and restores Bob's session before he replies. The group example
distributes a sender key over two authenticated pairwise sessions. Alice rotates
it when Carol leaves and distributes the new epoch to Bob.

[README.mbt.md](README.mbt.md) contains executable examples for classic and
hybrid sessions, encrypted headers, identity verification and group delivery.
[BENCHMARKS.md](BENCHMARKS.md) records the benchmark commands, inputs and timings.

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

The three-platform CI validates all four backends, executable examples, independent
test vectors and deterministic delivery scenarios. The separate
Node oracle pins `@signalapp/libsignal-client` for XEdDSA verification, exact
Safety Number results and normalized group delivery outcomes. See the
[test vector sources](testdata/vectors/SOURCES.md).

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
