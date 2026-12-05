# ml-kem-py

ML-KEM (FIPS 203, the NIST post-quantum key-encapsulation standard formerly known as Kyber) written from the spec in one file of pure Python. Standard library only. Python 3.10 or newer.

It covers all three parameter sets: ML-KEM-512, ML-KEM-768 and ML-KEM-1024. It matches all **240 NIST ACVP test cases**: key generation, encapsulation, decapsulation including implicit rejection, and both input checks.

## Use

```python
from mlkem import ML_KEM_768

ek, dk = ML_KEM_768.keygen()      # encapsulation key (public), decapsulation key (secret)
key, c = ML_KEM_768.encaps(ek)    # 32-byte shared key and a ciphertext for the key holder
assert ML_KEM_768.decaps(dk, c) == key
```

```
$ python3 mlkem.py
ML-KEM-512: ek 800 B, dk 1632 B, ciphertext 768 B, shared key ..., match=True
ML-KEM-768: ek 1184 B, dk 2400 B, ciphertext 1088 B, shared key ..., match=True
ML-KEM-1024: ek 1568 B, dk 3168 B, ciphertext 1568 B, shared key ..., match=True
```

NIST recommends ML-KEM-768 as the default parameter set (NIST IR 8547, October 2026).

## Tests

```
python3 -m unittest discover -s tests -v
```

`tests/vectors.json` is an offline subset of NIST's official ACVP vectors (90 cases): every key-generation case, stored as SHA-256 digests of the expected keys, plus full cases for encapsulation, decapsulation (valid and rejected) and both key checks for each parameter set.

To run all 240 official cases, download the two `internalProjection.json` files from [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files) (folders `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`) into one folder, then run either of these:

```
python3 tests/acvp.py run <that folder>
ACVP_DIR=<that folder> python3 -m unittest discover -s tests
```

## Map to FIPS 203

| FIPS 203 | Here |
|---|---|
| Algorithms 5 and 6, ByteEncode and ByteDecode | `_byte_encode`, `_byte_decode` |
| Section 4.2.1, Compress and Decompress | `_compress`, `_decompress` |
| Algorithms 7 and 8, SampleNTT and SamplePolyCBD | `_sample_ntt`, `_cbd` |
| Algorithms 9 to 12, NTT, inverse NTT and multiplication | `_ntt`, `_intt`, `_mul_ntt` |
| Algorithms 13 to 15, K-PKE | `_pke_keygen`, `_pke_encrypt`, `_pke_decrypt` |
| Algorithms 16 to 18, internal ML-KEM | `keygen_internal`, `encaps_internal`, `decaps` |
| Sections 7.2 and 7.3, input checks | `check_ek`, `check_dk` |
| Algorithms 19 and 20, ML-KEM KeyGen and Encaps | `keygen`, `encaps` |

## Honest limits

- **For learning, not for protecting data.** Python big-integer and list arithmetic is not constant-time, so timing can leak secrets. Nobody has audited this code. For real use, pick a vetted library: OpenSSL 3.5 or later, liboqs, or your platform's crypto library.
- Randomness comes from Python's `secrets` module (the OS random source).
- `hashlib` cannot squeeze SHAKE incrementally, so `_sample_ntt` re-derives a longer output in the rare case 840 bytes are not enough. The output is the same as the spec's, just slower.
- Secret keys stay in ordinary Python memory and are never wiped.
- It is slow next to C implementations. That's fine for reading the spec, not for a busy server.

## License

MIT. See LICENSE.

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound
