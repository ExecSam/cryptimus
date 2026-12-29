# libsqlite3-sys, patched

`libsqlite3-sys` 0.39.1 (MIT, the rusqlite developers), changed so that the
`bundled` feature compiles SQLite3 Multiple Ciphers (the `sqlite3mc-src`
crate, MIT, plain SQLite plus page encryption) in place of the stock
amalgamation, with `SQLITE_TEMP_STORE=2` so sorts and `VACUUM` never spill
decrypted pages to a temporary file. A password-protected vault is encrypted
whole by it (`crates/oryxis-vault/src/store/sealed.rs`).

The other edits: the `rerun-if-changed` line of the wasm VFS is gone from
`build.rs` (the file is not here, and Cargo rebuilds on every run for a
missing one), and `Cargo.toml` is a `[workspace]` of its own instead of
taking its lints from rusqlite's.

Left out of the copy because nothing here compiles them: the stock
`sqlite3.c` / `.h`, the `sqlcipher` folder and the wasm VFS.

Keep `LIBSQLITE3_SYS_USE_PKG_CONFIG` and `LIBSQLITE3_FLAGS` unset for a
release: the first links a system SQLite, which has no encryption (the link
then fails on `sqlite3_key_v2`).

**When rusqlite moves:** copy the matching `libsqlite3-sys` here again, make
the same edits (`sqlite3mc-src` build dependency, the bundled source in
`build.rs`) and pin the `sqlite3mc-src` release that carries the SAME SQLite
version. The bindings are not regenerated, so a mismatch would be silent; the
`linked_sqlite_is_the_pinned_multiple_ciphers_build` test in `oryxis-vault`
fails on it. Dropping the patch fails at link time: `sqlite3_key_v2` exists in
no plain SQLite.
