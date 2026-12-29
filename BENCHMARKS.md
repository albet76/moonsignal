# MoonSignal benchmarks

Run the five protocol benchmarks from the repository root.

```sh
moon bench --release --target wasm bench/protocol
```

The measurements below are from one Windows 11 run on an Intel Core i7-13650HX
with MoonBit 0.1.20261218 and moonc 1.0.0-rc3. They use the Wasm release backend.
Inputs and randomness are fixed fixtures. Each reported sample averages one
batch of the indicated size.

| Operation | Mean ± standard deviation | Min–max | Samples × batch size |
| --- | ---: | ---: | ---: |
| X3DH 3-DH, both peers | 12.77 ms ± 1.46 ms | 11.95–17.49 ms | 40 × 9 |
| PQXDH 3-DH with ML-KEM-1024, both peers | 19.35 ms ± 459.00 µs | 18.86–20.51 ms | 40 × 6 |
| Double Ratchet encrypt and decrypt, 128 bytes | 95.77 µs ± 1.22 µs | 94.21–98.18 µs | 80 × 1046 |
| Restore and receive 100 positions ahead, then decrypt the first skipped message | 1.76 ms ± 20.39 µs | 1.72–1.79 ms | 40 × 55 |
| Sender Keys broadcast, 128 bytes, one sender and three receivers | 23.09 ms ± 5.27 ms | 19.18–36.44 ms | 40 × 6 |

The handshake rows start with prekeys already generated. The Double Ratchet
128-byte row uses an established chain and excludes a DH rotation. The group row
includes one signature and three receiver verifications. These results describe
this build and machine, without network or storage overhead.
