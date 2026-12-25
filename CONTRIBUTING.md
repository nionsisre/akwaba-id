# Contributing

Thank you for your interest in Akwaba ID.

## Before a pull request

```sh
cd proofs && lake build && lake build difftest && cd ..
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

Any change to the authorization model goes in both places, `proofs/Authz` and
`crates/authz`, with the theorems kept free of `sorry` and of warnings, and the
differential test passing. Changes to the console are rebuilt with
`cd console && npm ci && npm run build`, and the files written in
`crates/server/assets/console/` are committed.

## Translations

Corrections by native speakers are very welcome: the sign-in texts are in
`crates/server/src/i18n.rs`, the console's in `console/src/locales/`.

## License

By contributing you agree that your contribution is licensed under the Apache License 2.0.
