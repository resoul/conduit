# Security & Trust Boundaries

Conduit builds its entire runtime, standard library, and network protocols directly on Rust `std` with **zero third-party runtime crates**. This page documents the security design, defaults, and explicit boundaries of the platform.

---

## Built-In TLS 1.2 / 1.3 Client

Outbound HTTPS (`cdt.http`), WSS (`cdt.ws`), PostgreSQL (`sslmode`), MySQL (`ssl-mode`), Redis (`rediss://`), and SMTP (`smtps://` or required STARTTLS) use Conduit's built-in TLS 1.2 / 1.3 implementation:

- **Defaults & Verification**: Certificate chain validation, hostname matching, X.509 Name Constraints, and Key Usage / EKU checks (`verify-full`) are enabled by default for non-loopback connections (database TLS defaults can be relaxed only via explicit URL parameters).
- **Certificate / SPKI Pinning**: HTTP clients (`c.pin_sha256(...)`) and database or SMTP URLs (`sslpin=sha256:...`) support leaf certificate or SubjectPublicKeyInfo (SPKI) SHA-256 pinning for high-assurance endpoints.
- **Constant-Time Primitives**: AEAD tag verification, Finished message verification, X25519, P-256, Poly1305, and GHASH portable paths are implemented with constant-time comparisons (`constant_time_eq`) and branchless field arithmetic.
- **Explicit Scope Boundaries**:
  - **No CRL or OCSP**: Certificate revocation checking (CRL/OCSP) is not performed. Pair `verify-full` with `pin_sha256` where revocation resilience is required.
  - **Server-Side Transport**: Conduit terminates HTTP/1.1, WebSockets, and cleartext HTTP/2 (`h2c` prior knowledge) for gRPC (`cdt.grpc`); server-side TLS is intentionally delegated to a reverse proxy (Caddy, nginx, or Envoy).
- **HTTP/2 & gRPC DoS Protections**: Bounded output queues and concurrency permits (`max_h2_connections`, `max_concurrent_rpcs`, `MAX_CONCURRENT_STREAMS = 64`), per-stream/connection flow-control windows, rapid-reset protection (CVE-2023-44487), `CONTINUATION`/empty-`DATA`/`PING`/`SETTINGS` flood caps, HPACK dynamic-table and header-list limits, two-phase `GOAWAY` shutdown, and a default 4 MiB gRPC message size limit (`RESOURCE_EXHAUSTED`).
  - **No Third-Party Crypto Audit**: While verified continuously against the C2SP Wycheproof vector suite and `cargo-fuzz`, the custom TLS stack has not undergone an external third-party cryptographic audit.

---

## Capability Sandbox & Filesystem Safety

- **Capability Sandbox (`--sandbox` / `--deny-all`)**: Opt-in fine-grained allow/deny flags for filesystem read/write, outbound/bind network hosts, subprocess execution, and environment variable reads (`--allow-read`, `--deny-read`, `--allow-net`, etc.). Child `spawn` and cron VM instances inherit parent permissions.
- **SMTP Capabilities**: `cdt.mail` checks the permitted SMTP host and port before DNS or TCP access. STARTTLS downgrade and AUTH before TLS are rejected; `starttls=none` is limited to loopback and cannot use credentials. Diagnostics omit the SMTP URL and secrets; server reply text is sanitized and truncated.
- **Path Containment**: `path.safe_join(root, rel)` canonicalizes targets and enforces containment inside `root` (and static file serving uses Linux `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS` where supported).
- **SSRF Protection**: `http.Client.deny_private_addrs()` blocks loopback, RFC 1918 private networks, CGNAT, link-local / cloud metadata IPs (`169.254.169.254`), and private IPv6 ranges (including after redirect resolution).
- **Secret Hygiene**: CSPRNG buffer clearing uses volatile zeroization, and the `Argon2id` password hashing queue applies bounded concurrency with `503 Service Unavailable` shedding under saturation.
- **Supply Chain & Reproducible Builds**: `conduit.lock` records resolved git commits and SHA-256 tree digests, checking out exact locked commits on fresh git clones (`src/pkg.rs`). Release installers (`install.sh`) support `minisign` signature verification via `CONDUIT_MINISIGN_PUBKEY` and `CONDUIT_REQUIRE_SIG=1`.

---

## Continuous Verification

Conduit's security CI (`.github/workflows/security.yml`) runs:
- **C2SP Wycheproof**: Cryptographic vector verification for AES-GCM, ChaCha20-Poly1305, P-256, P-384, RSA PKCS#1 v1.5 / PSS, X25519, X.509 Name Constraints, and strict DER parsing.
- **Bounds-Checked VM Verification (`checked-vm`)**: Builds and tests the VM dispatch loop without raw pointer indexing (`cargo test --features checked-vm --lib -- vm::tests`) alongside instruction fuel limits (`Vm::call_with_fuel`).
- **libFuzzer (`cargo-fuzz`)**: Continuous fuzzing targets covering JSON decoding, HTTP request/response parsing, HTTP/2 frame & HPACK decoding (`h2_frames`, `hpack_decode`), gRPC/protobuf wire framing & schema decoding (`grpc_framing`, `proto_decode_schema`), multipart/urlencoded forms, WebSocket frames/handshake, deflate/gzip inflation, TLS/X.509 handshake parsing, regex compilation/matching, PG/MySQL/Redis/SMTP-MIME (`mail_wire`) wire decoders, JWT/URL/CSV parsers, `.cdtb` bundles (both decoding `bundle_decode` and bounded execution `bundle_exec`), and the Conduit frontend (`lexer` / `parser` / `check`).
- **Miri & AddressSanitizer**: Undefined-behavior checking on `unsafe` VM/crypto hot paths (`Miri`) and full library `--lib` test execution under `AddressSanitizer`.
