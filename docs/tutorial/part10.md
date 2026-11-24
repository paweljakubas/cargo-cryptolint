# Part 10: Cryptographic textbook guidance in practice

This part shows how `cargo-cryptolint` turns textbook cryptographic guidance
into actionable rules and a policy profile. The rules in this chapter are based
on common recommendations from *Mammeri, Z. Z. — Cryptography: Algorithms,
Protocols, and Standards for Computer Security* and from NIST SP 800-57 / SP
800-131A.

## Rules introduced in this part

| Rule | What it catches | Default severity |
|---|---|---|
| `primitive-misuse/aes-cbc` | AES-CBC without authentication or an unpredictable IV | warn |
| `primitive-misuse/custom-rng` | Non-standard or custom RNGs (`Xorshift`, `Mersenne`, `CustomRng`, …) | warn |
| `primitive-misuse/small-rsa-exponent` | RSA public exponent smaller than 65537 | warn |
| `primitive-misuse/non-approved-ec-curve` | Curves such as `Secp256k1` or custom curves | warn |

Each warning includes an attack scenario, a help message, and references such as
CWE-327, CWE-338, CWE-780, FIPS 186-5, and NIST SP 800-38A.

## Run the examples

The `examples/tutorial/ch10-textbook-rules/` crate demonstrates each rule:

```bash
cd examples/tutorial/ch10-textbook-rules
cargo cryptolint --policy nist-sp-800-57 --no-fail
```

You should see warnings for:

* AES-CBC usage (`primitive-misuse/aes-cbc`)
* a toy `Xorshift` RNG (`primitive-misuse/custom-rng`)
* RSA key generation with `e = 3` (`primitive-misuse/small-rsa-exponent`)
* use of `Secp256k1` (`primitive-misuse/non-approved-ec-curve`)

## NIST SP 800-57 policy profile

The `nist-sp-800-57` built-in policy combines NIST SP 800-131A algorithm
transitions with SP 800-57 key-management hygiene. Apply it with:

```bash
cargo cryptolint --policy nist-sp-800-57 --no-fail
```

The policy denies legacy primitives (MD5, SHA-1, DES, RC4, small RSA keys,
unsafe curves) and warns on the new primitive-misuse rules, nonce reuse, and
secret-lifecycle issues.

## Exercises

1. Replace the AES-CBC call in `ch10-textbook-rules/src/lib.rs` with
   `aes_gcm::Aes256Gcm` and rerun the linter.
2. Change the RSA exponent from `3` to `65537` and verify the
   `small-rsa-exponent` warning disappears.
3. Compare the findings under `--policy nist-sp-800-131a` and
   `--policy nist-sp-800-57`. The 800-57 profile adds the new textbook rules.

## See also

* [Part 3: CI & workflow](part3.md) for gating on these rules in CI.
* [Part 4: Customization](part4.md) for tuning severity per project.
* [NIST SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/publications/detail/sp/800-57/final)
* [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/publications/detail/sp/800-131a/rev-2/final)
