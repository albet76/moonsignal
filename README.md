# MoonSignal

MoonSignal implements Signal's XEdDSA signature scheme, the X3DH handshake and
the Double Ratchet as a Sans-I/O MoonBit library. This first milestone runs on
`native`, `wasm`, `wasm-gc` and `js`.

```sh
moon update
moon check --deny-warn --target all
moon test --target all
moon run examples/alice_bob_chat
```

The example opens a session with a one-time prekey, delivers ciphertexts out of
order, rejects a replay, and restores Bob's stored session before he replies.
[README.mbt.md](README.mbt.md) contains an executable API example.

Import `albet76/moonsignal` for `Session`, `ResponderKeys`, `InitialMessage`,
`SignalMessage` and `MemoryStore`. The `crypto`, `wire`, `x3dh` and `ratchet`
packages expose the lower-level APIs.

## Integration

- Supply a cryptographically secure implementation of `CryptoRng`. The demo
  uses a deterministic test source. Supply each peer's trusted identity to the
  session entry points.
- Preserve one-time prekey consumption and any accepted session together in
  durable integrations. With X3DH 3-DH, initial messages are replayable if the
  application discards the session and its replay records.
- Treat snapshots like live private keys. They require authenticated storage
  with rollback protection. Garbage-collected backends can retain copies of
  secret material even when a mutable buffer has been cleared.
- The project uses a versioned MoonSignal wire encoding and MoonSignal-specific
  KDF labels. Interoperability with Signal clients and libsignal is outside
  this milestone.
- XEdDSA signing currently uses variable-time BigInt arithmetic. This milestone
  is for evaluation and needs hardened signing and an independent review before
  production deployment.

Apache-2.0. See [NOTICE](NOTICE) and [test vector sources](testdata/vectors/SOURCES.md).
