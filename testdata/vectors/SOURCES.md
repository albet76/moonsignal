# Test vector sources

| Test | Source |
| --- | --- |
| X25519 agreement | [RFC 7748 §6.1](https://www.rfc-editor.org/rfc/rfc7748#section-6.1), Alice's private key, Bob's public key and their shared secret |
| HKDF-SHA-256 | [RFC 5869 Appendix A.1](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1), test case 1 |
| AES-256-CBC | [NIST SP 800-38A Appendix F.2.5](https://csrc.nist.gov/pubs/sp/800/38/a/final), the first two blocks of the encryption example |
| XEd25519 verification | [RFC 8032 §7.1](https://www.rfc-editor.org/rfc/rfc8032#section-7.1), TEST 2 signature and message, with the sign-zero Edwards public key converted to Montgomery u = (1 + y)/(1 - y) using [XEdDSA §5](https://signal.org/docs/specifications/xeddsa/#curve25519) |
| XEd25519 signing | [Signal XEdDSA §3](https://signal.org/docs/specifications/xeddsa/#xeddsa); independently computed with [PyNaCl 1.6.2](https://github.com/pyca/pynacl) for Edwards base-point multiplication and Python SHA-512, then checked with libsodium Ed25519 verification. Keys are 32 copies of 0x91 or 0x11 before clamping, the message is `hello` and the random input is bytes 0 through 63. |
| X3DH | [Signal X3DH §3](https://signal.org/docs/specifications/x3dh/#the-x3dh-protocol); independently derived with [python-xeddsa 1.2.0](https://python-xeddsa.readthedocs.io/en/latest/xeddsa.html) X25519 and Python HMAC-SHA-256. The four fixed private keys repeat ASCII A, B, S and O, the ephemeral bytes are 73 through 104, and the profile uses `MoonSignal_X3DH_v1` as HKDF info. |
| Session determinism | Project-generated known-answer SHA-256 digests from the native backend for a fixed 4-DH session with out-of-order ciphertexts and snapshot restoration. The same expected digests are used on all four backends. |
| Official XEd25519 oracle | tools/oracle generates both signatures using the same fixed test inputs. The pinned upstream @signalapp/libsignal-client verifies both signatures and rejects the changed messages. |
| ML-KEM-1024 key generation | [NIST ACVP ML-KEM-keyGen-FIPS203](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json), tcId 51. The input is d concatenated with z, and the expected digest is SHA-256 of the published encapsulation key. |
| Safety Number | The pinned official libsignal Fingerprint API evaluates the two public fixture keys and stable identifiers alice and bob, 5200 rounds, and scan version 2. tools/oracle compares both display and binary results. |
| Sender Keys behavior | The pinned official libsignal Sender Key APIs run the same three-member delivery and rotation sequence. The comparison normalizes delivered plaintext and membership outcomes across the two wire profiles. |
