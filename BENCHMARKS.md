# MoonSignal benchmarks

Run the five protocol benchmarks from the repository root.

```sh
moon bench --release --target wasm bench/protocol
```

The measurements below are from one Windows 11 run on an Intel Core i7-13650HX
with MoonBit 0.1.20261126 and moonc 1.0.0-rc1. They use the Wasm release backend.
Inputs and randomness are fixed fixtures. Each reported sample averages one
batch of the indicated size.

| Operation | Mean ± standard deviation | Min–max | Samples × batch size |
| --- | ---: | ---: | ---: |
| X3DH 3-DH, both peers | 17.50 ms ± 0.17 ms | 17.29–17.91 ms | 40 × 6 |
| PQXDH 3-DH with ML-KEM-1024, both peers | 27.65 ms ± 0.40 ms | 27.06–28.23 ms | 40 × 4 |
| Double Ratchet encrypt and decrypt, 128 bytes | 121.21 µs ± 2.03 µs | 118.26–125.74 µs | 80 × 815 |
| Restore and receive 100 positions ahead, then decrypt the first skipped message | 2.28 ms ± 0.03 ms | 2.24–2.34 ms | 40 × 43 |
| Sender Keys broadcast, 128 bytes, one sender and three receivers | 31.37 ms ± 0.42 ms | 30.67–32.09 ms | 40 × 4 |

The handshake rows start with prekeys already generated. The Double Ratchet
128-byte row uses an established chain and excludes a DH rotation. The group row
includes one signature and three receiver verifications. These results describe
this build and machine, without network or storage overhead.
