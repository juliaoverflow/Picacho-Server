# AGENTS.md

Picacho Server: mail server in Rust (IMAP, JMAP, SMTP, POP3, CalDAV/CardDAV/WebDAV, Sieve, outbound queue) in one binary, with a Svelte 5 postmaster console embedded at build time. Built to serve the Picacho app (`../Picacho`), including Pinal's zero-access mail.

- Code map: `README.md` → "Layout" (path → what). The README is large: grep its headings (`rg -n '^#' README.md`), don't read it whole.
- Config: every option is documented in `config.example.toml`; startup config is `src/config.rs`, live settings `src/settings.rs`. A new option goes in both the code and `config.example.toml`.
- Crypto choices and CNSA status: `docs/CRYPTO.md`. Update it when an algorithm, key size or TLS policy changes.
- Zero-access mail: `README.md` → "Zero-access mail (Pinal)"; code in `src/za*.rs`, `src/jmap/za_*.rs`. Test vectors from the app are `tests/fixtures/za-*.json`.

## Layout

`src/main.rs` (CLI) → `src/server.rs` / `src/state.rs`. Storage: `db.rs`/`dbx.rs` (SQLite or PostgreSQL via sqlx), `blob.rs` (local / S3 / database). Protocols: `imap/`, `smtp/`, `jmap/`, `dav/`, `sieve/`, `pop3.rs`, `outbound/`, `queue.rs`. Console: `src/web/` (API) and `web/` (Svelte app, built into `web/dist`).

Unit tests sit in sibling `*_tests.rs` files pulled in with `#[cfg(test)] #[path = "…_tests.rs"] mod tests;`. End-to-end tests are in `tests/`.

Large files (`imap/mod.rs`, `dav/jscal.rs`, `web/api.rs`, `dav/mod.rs`, `db.rs`): use `rg`, read around the symbol.

## Running

```sh
cd web && npm ci && npm run build && cd ..   # only if you change or need the console
cargo run -- --config config.dev.toml        # unprivileged ports, data in target/dev-data
```

## Before finishing

```sh
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked          # slow: run a subset first, e.g. `cargo test --locked --lib imap::` or `--test dav_bind`
```

- The tree isn't rustfmt-formatted. Don't run `cargo fmt`; match the surrounding style.
- Changes to SQL: set `PICACHO_TEST_POSTGRES=postgres://user@host:port` and run `--test server_extras --test client_extensions --test app_requests` against PostgreSQL too.
- Console changes: `npm run build` in `web/` must pass.
- `scripts/imaptest.sh`, `scripts/davtest.sh` and `cargo test --test kerberos -- --ignored` need Docker or a Kerberos realm; run them only when asked or when touching that protocol.

## Don't

- Edit `[patch.crates-io]` or switch path/git deps in `Cargo.toml` unless asked. `mail-auth` and `pgp` point at `../Picacho-Patches` on purpose for now.
- Change the `edition` or the rustls/aws-lc provider features (post-quantum TLS depends on them).
- Commit `config.toml`, `.env`, `data/`, keys or `web/dist`. Don't read or print `.env`.
- Remove protocol limits or timeouts (line, literal, message, recipient, per-IP connection, MIME nesting).
- Compare secrets without constant time, or log credentials, tokens or message content.
- Touch `target` (a symlink to a shared cache; it also holds dev data).
- Push, open PRs, or publish images unless asked.

## Code Comments, Console Copy & Writing Style
### Code Comments
- **Explain *why*, never *what*.** Do not narrate code (`// increment counter`, `// fetch user`, `// return early`). Only comment non-obvious workarounds, edge cases, constraints, or business rules. Cite the RFC section where a rule comes from.
- **Keep comments sparse.** No section banners (`// === Helpers ===`), no inline change narration (`// added null check`), and no repeating what the function or variable name already says.
- **No docstrings on internal helpers.** Skip JSDoc/docstrings/type-narration on private functions, small utilities, or self-explanatory methods.

### Console and Protocol Copy
- **Short, plain, and human.** Write everyday copy without corporate fluff, fake apologies, or filler (use `"Save failed. Try again."` instead of `"We're sorry, an unexpected error occurred while attempting to save your changes."`).
- **One idea per string.** Avoid multi-sentence explanations in labels, tooltips, error messages or SMTP/IMAP response text unless explicitly asked.

### No AI-Speak (UI Copy, Docs, Commits & Replies)
- **Ban AI buzzwords.** Avoid words like *delve, seamless, effortlessly, streamline, elevate, empower, unlock, robust, leverage, comprehensive,* and *crucial*.
- **Avoid robotic phrasing.** Skip "Not just X — it's Y" constructions, excessive em-dashes, filler adverbs (*simply, easily, seamlessly*), and sycophantic or overly polite openers (*"Great!", "Feel free to..."*).
- **Default to brevity.** Cut throat-clearing, hedging, and redundant adjectives. Say it in 5 words instead of 15; if a word adds no information, delete it.

## Commits

Conventional Commits in plain voice: `feat: add docker-compose.yml`, `fix(imap): …`. New features, limits and test results go in `README.md` (Features, Known limits, Testing, Layout).
