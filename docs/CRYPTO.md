# Cryptography inventory

Which algorithms Picacho Server uses for key establishment, signatures,
certificates and encryption, and how each stands against NSA's CNSA suites
and quantum computers. The NSA asks operators to keep such an inventory.
CNSA 1.0 allows AES-256, SHA-384, ECDH/ECDSA on P-384 and RSA/DH of 3072
bits or more. CNSA 2.0 adds ML-KEM-1024 and ML-DSA-87, and its transition
replaces the classical algorithms.

Status: ✓ approved, ✗ not approved, ~ depends on the other party.

## Policies

| Setting | What it does |
|---|---|
| Default | TLS offers post-quantum key exchange first, keeps classical algorithms for interoperability, and makes P-384 certificate keys. |
| `[crypto] cnsa = true` | The server's listeners accept only CNSA's TLS choices. It also makes RSA-3072 DKIM keys and neither makes nor signs with Ed25519 ones, accepts only ES384 or RSA-3072+ (SHA-384/512) access tokens, and turns Web Push off. Connections this server makes to others keep the default policy, because the remote side decides what it supports. |

The code is in `src/tls.rs` (`provider`, `policy`) and the setting in `src/config.rs` (`Crypto`).

## Key establishment

| Where | Default | `cnsa` | Notes |
|---|---|---|---|
| TLS listeners (IMAP, POP3, SMTP, submission, ManageSieve, HTTPS) | X25519MLKEM768 or ML-KEM-1024, then P-384, then X25519 or P-256 | ML-KEM-1024 ✓, P-384 ✓ | rustls on AWS-LC. The listener picks the most secure group the client supports, whatever the client lists first; the client's order decides only between groups joined by "or". A TLS 1.3 client that sent no key share for that group gets a HelloRetryRequest, which costs one more round trip (for example a client without ML-KEM that sends only an X25519 share but supports P-384). The hybrid protects sessions recorded now from a future quantum computer. With `cnsa`, browsers fall back to P-384, since they don't offer ML-KEM-1024. |
| Outgoing TLS (SMTP delivery, LDAP, PostgreSQL, HTTP clients, ACME, relays) | offers X25519MLKEM768, ML-KEM-1024, X25519, P-384, P-256, in this order | same | The remote server chooses. Same `provider` (`src/outbound/mod.rs`, `src/ldap.rs`, `src/ops.rs`). The process default is installed for libraries that build their own clients (reqwest, lettre, hyper-rustls). sqlx uses AWS-LC's default groups, which put X25519MLKEM768 first. |
| Zero-access sealing (`src/za.rs`) | HPKE X25519 + HKDF-SHA256 + AES-256-GCM | ✗ unchanged | The format is shared with Pinal's apps (`za.js`). Moving to a hybrid ML-KEM KEM needs a new format version, agreed with Pinal Accounts and the apps, plus resealing stored keys. **This is the most important open item:** this ciphertext is kept for a long time. |
| OpenPGP keys made for accounts (`src/encryption.rs`) | Curve25519 ECDH | ✗ unchanged | Must stay what mail apps read until OpenPGP's post-quantum keys (draft-ietf-openpgp-pqc) are deployed in them. |
| DPoP proofs (`src/dpop.rs`) | ES256, ES384, EdDSA, PS256, PS384, RS256 | same | The app picks the key (the Picacho app: ES256). With `cnsa` the access token's own signature still has to be CNSA's; the proof only adds to it. |
| Web Push (`src/jmap/push.rs`) | P-256 ECDH, AES-128-GCM (RFC 8291) | off | The standard requires these algorithms, so `cnsa` turns Web Push off. EventSource and WebSocket push work over TLS instead. |

## Signatures and certificates

| Where | Default | `cnsa` | Notes |
|---|---|---|---|
| Server certificate key (ACME, self-signed: `src/acme.rs`, `src/tls.rs`) | ECDSA P-384 | ✓ | An existing P-256 or RSA ACME key is replaced at a renewal once DNS allows it (see below). Self-signed files that already exist are kept, because clients may have accepted them. |
| Configured certificates (`[tls] cert/key`) | whatever is configured | warning if not P-384, P-521 or RSA-3072+ | Checked at startup and at every reload. |
| DKIM signing (`src/smtp/delivery.rs`) | RSA-2048 and Ed25519 (RFC 8463), SHA-256: two signatures | RSA-3072 for new keys, no Ed25519 | DNS records hold RSA keys as a SubjectPublicKeyInfo, which every verifier reads. Existing RSA keys are kept; regenerate them in the console to change. Receivers that don't know Ed25519 use the RSA signature. Domains from before have RSA alone until an Ed25519 key is added in the console. DKIM has no post-quantum algorithm yet. |
| ARC sealing (`src/smtp/mod.rs`) | the primary domain's RSA DKIM key | same | Stays RSA, which every receiver can check. |
| Access tokens from the identity provider (`src/resource.rs`) | RS/PS 256–512 (RSA-2048+), ES256, ES384, EdDSA | ES384, or RS/PS 384/512 with RSA-3072+ | The provider chooses. With `cnsa`, check that Pinal Accounts signs with one of these. |
| VAPID for Web Push | ES256 (RFC 8292) | off | |
| Checking others' signatures (certificate chains, S/MIME incl. legacy SHA-1, inbound DKIM/ARC, DNSSEC for DANE) | ~ | ~ | Refusing the other party's algorithms would refuse their mail or connection. |
| Revocation of S/MIME signers and BIMI mark certificates (`src/revocation.rs`) | ~ | ~ | CRLs from the addresses in the certificates, once the chain reaches a trusted anchor. webpki checks each list's signature (RSA-2048+ or ECDSA P-256/P-384 with SHA-256 or better, Ed25519) with the issuer's key. BIMI: always; a revoked certificate fails, a list out of reach is a `temperror`. S/MIME: only with `security.smime_revocation`; a list out of reach fails the signature only with `security.smime_revocation_required`. |
| OCSP for S/MIME signers' certificates that name no CRL, or none that can be had (`src/ocsp.rs`) | off | ~ | Only with `security.smime_ocsp`, since a request names the certificate. Trusted: the certificate's issuer, or a responder it certified directly (id-kp-OCSPSigning), which is checked by CRL itself unless its certificate has id-pkix-ocsp-nocheck. webpki checks the signatures, with the algorithms it takes for CRLs. SHA-1 only names the issuer and the responder (RFC 6960 §4.1.1, §4.2.1); nothing is trusted because of it. No nonce: answers hold from thisUpdate to nextUpdate, or an hour without one. |
| Transparency proofs of BIMI mark certificates (`src/ct.rs`) | ~ | ~ | A mark certificate needs a proof (SCT, RFC 6962) signed with ECDSA P-256 by a log in `assets/bimi/ct-logs.pem`, the ones the BIMI Group accepts, or it fails. webpki checks the signature. |
| ACME account key (instant-acme) | ES256 | ~ | Chosen by the library; the CA only uses it to sign requests. |

### Moving the ACME key to P-384 without breaking DANE

1. When the current key isn't P-384, the server makes the next key (`<data_dir>/tls/acme-next-key.pem`). The console's DNS records then list its `3 1 1` TLSA record next to the current one.
2. At each check (twice a day) and renewal, the server looks up the DNSSEC-validated TLSA records for `_25._tcp.<host>`:
   - If no DANE-EE key record pins the current key, the key changes now.
   - If the current key is pinned, it waits until a record for the next key appears, and then for two more days (longer than resolvers cache records).
3. The key changes with a new certificate. Afterwards, remove the old TLSA record.

## Symmetric cryptography and hashes

| Where | Algorithm | CNSA | Notes |
|---|---|---|---|
| Storage encryption (`src/blob.rs`), zero-access content | AES-256-GCM | ✓ | Already secure against quantum attacks. |
| TLS cipher suites | AES-256-GCM first, then AES-128-GCM and ChaCha20 (TLS 1.2 allowed) | TLS_AES_256_GCM_SHA384 only, TLS 1.3 only | |
| DPoP nonces (`src/dpop.rs`) | HMAC-SHA-384 | ✓ | The key is made at first use and kept in the database. |
| JMAP states for tokens without mail (`src/jmap/without_mail.rs`) | AES-256-GCM, nonce from HMAC-SHA-384 | ✓ | Hides how far the account's change counter moved. The same state encrypts the same way, because apps compare them. The key is made at first use and kept in the database. |
| Cookies for public links with a password (`src/dav/link_password.rs`) | HMAC-SHA-384 | ✓ | The key is made at first use and kept in the database. A new link password ends the cookies. |
| Tokens of public links, where they're kept (`dav.public_links_kept`, `src/dav/link_kept.rs`) | AES-256-GCM | ✓ | The key is derived with HMAC-SHA-384 from the storage encryption key, which is in a file and not in the database. Whoever has both can use the links, as they can read the files. Without storage encryption only the tokens' SHA-256 is kept. |
| HMACs (sessions, URLAUTH, storage keys, SRS, webhooks, addresses hidden in DMARC failure reports), SCRAM-SHA-256 | SHA-256 | ✗ unchanged | Secure against quantum attacks at this strength. Moving them to SHA-384 would invalidate existing sessions, tokens and stored SCRAM keys. SCRAM-SHA-512 is offered once every account has keys. The -PLUS mechanisms bind to the connection with `tls-exporter` (TLS 1.3) or `tls-server-end-point`. |
| Passwords, those of public file links too | Argon2 | not covered | |

## Open items

- **Zero-access and OpenPGP:** post-quantum formats, which need Pinal and the mail apps.
- **ML-DSA certificates:** need CAs, browsers and mail clients to support them. Until then, P-384 is used.
- **CNSA 2.0 for outgoing connections:** remote mail servers rarely offer ML-KEM-1024 or P-384-only TLS 1.3, so applying it would make delivery fall back to plaintext or fail.
