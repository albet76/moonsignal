# Test vector sources

| Test | Source |
| --- | --- |
| X25519 agreement | [RFC 7748 §6.1](https://www.rfc-editor.org/rfc/rfc7748#section-6.1), Alice's private key, Bob's public key and their shared secret |
| HKDF-SHA-256 | [RFC 5869 Appendix A.1](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1), test case 1 |
| AES-256-CBC | [NIST SP 800-38A Appendix F.2.5](https://csrc.nist.gov/pubs/sp/800/38/a/final), the first two blocks of the encryption example |
| XEd25519 verification | [RFC 8032 §7.1](https://www.rfc-editor.org/rfc/rfc8032#section-7.1), TEST 2 signature and message, with the sign-zero Edwards public key converted to Montgomery u = (1 + y)/(1 - y) using [XEdDSA §5](https://signal.org/docs/specifications/xeddsa/#curve25519) |
