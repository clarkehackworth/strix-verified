---
name: cryptographic-weakness
description: Cryptographic weaknesses — weak hashes (MD5/SHA1), broken or custom ciphers, ECB mode, static/predictable IVs and nonces, insecure randomness for security tokens, and hardcoded or weak keys
---

# Cryptographic Weakness

Cryptography fails quietly: the code runs, the output looks random, and the weakness only shows when an attacker inverts a hash, forges a token, or decrypts a value that should have been safe. This class is about the primitives and how they are used, not about where a key leaked (that is information disclosure) or how a JWT is validated (that is authentication/JWT).

## What to look for

**Hashing**
- Passwords stored as unsalted MD5/SHA1, or any fast hash without a work factor (no bcrypt/scrypt/argon2). An MD5 hash in a response or database is a finding on its own.
- Integrity or signatures built on MD5/SHA1.
- A "hash" used where a MAC is required (length-extension on `hash(secret || message)`).

**Symmetric encryption**
- ECB mode (identical plaintext blocks → identical ciphertext blocks).
- A static or predictable IV/nonce; nonce reuse under CTR/GCM.
- A custom or home-grown cipher, XOR "encryption", or a reversible encoding (base64, hex) passed off as encryption.

**Randomness**
- Security tokens (reset tokens, session ids, coupons, API keys, OTP) from a non-cryptographic RNG (`Math.random`, `rand()`, time-seeded) or from predictable inputs (timestamp, incrementing counter, user id).
- Predictable "unguessable" identifiers.

**Keys and secrets handling**
- Hardcoded symmetric keys or weak/short keys.
- A key derived from a low-entropy value.

## How to test

- Inspect any encoded or encrypted value you can observe: decode it, look for structure, replay it, flip bytes and watch the effect. A coupon, a premium/paywall token, a "continue code" or a signed blob are prime targets — recover the scheme and forge a valid one.
- Collect a series of generated tokens and check for order, timing correlation, or a short period. Predictability is the proof.
- From source, grep the crypto surface: `createHash('md5'|'sha1')`, `createCipheriv(...'ecb'...)`, a constant IV, `Math.random`/`Random()` feeding anything security-relevant, custom `encrypt`/`decrypt`/`sign` helpers.
- Prove impact: a forged token that is accepted, a decrypted secret, a predicted reset token that takes over an account. A weak primitive with no reachable consequence is recorded as the weakness it is, not inflated.

Record coverage under this class (``cryptographic weakness``) for each crypto surface you review, including the ones you clear.
