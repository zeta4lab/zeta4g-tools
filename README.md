# Zeta4G Client Tools

Zeta4G client tools and protocol contracts are available under Apache-2.0.
They connect to a separately installed Zeta4G server over Bolt, HTTPS,
and gRPC.

The server engine is maintained privately and distributed as binaries.
Contact zeta4lab@gmail.com to register for a free server license. Client
tools themselves require no registration.

## Build

Install the Rust toolchain specified in `rust-toolchain.toml` and a C/C++
toolchain, CMake, Clang, pkg-config, and protobuf-compiler.

```bash
cargo build --locked --release -p zeta4g-cli --target-dir target/cli
./target/cli/release/z4g --help
```

The workspace also contains the Bolt client and gRPC contracts for
building integrations. No server engine or server build is included.

## Connect

```bash
z4g shell --address 127.0.0.1:9045
```

Configure authentication and transport trust to match your server.
For local testing, use the server's explicit local-test profile.
Do not disable authentication for a production server.

## License

See LICENSE and NOTICE. Public client rights do not grant a license to
the proprietary server engine.
