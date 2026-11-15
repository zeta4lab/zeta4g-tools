# Contributing

Contributions to these public client and protocol packages are accepted
under Apache-2.0, as described in LICENSE.

Keep the client workspace independent of private server implementations.
Integration contracts should describe wire messages and client behavior.

Before submitting a change, run:

```bash
cargo fmt --all --check
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
```

Report security issues privately to zeta4lab@gmail.com.
