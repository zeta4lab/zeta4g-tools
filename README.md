# Zeta4G Client Tools

Zeta4G client tools and protocol contracts are available under Apache-2.0.
They connect to a separately installed Zeta4G server over Bolt, HTTPS,
and gRPC.

## Server license and hosted services

The [Apache-2.0 license](LICENSE) covers the client tools and protocol
contracts in this repository. Using these tools requires no registration.
They grant no rights to run or offer the separately distributed server.

Zeta4G server v1.0.0 ships under the [Registered Use License 1.2](https://github.com/zeta4lab/zeta4g-releases/blob/main/licenses/Registered-Use-1.2.txt).
It requires registration and grants use for the registered user's own personal
or business purposes. For third-party hosting or service provision, obtain
separate written permission from the copyright owner.

Server builds distributed under license 1.3 will expressly prohibit offering
Zeta4G to third parties as SaaS, hosting, a managed service or a cloud service
without separate written permission, whether paid or free. Personal or internal
organizational use on infrastructure you control, including remote or cloud
infrastructure, remains permitted subject to the applicable registration terms.
Earlier grants and separately licensed components retain their original terms.

For Base v1.0.0, use `z4g setup` on the server host to obtain the signed
license. Check v2 registration with `z4g setup --status`. See the
[installation guide](https://github.com/zeta4lab/homebrew-tap).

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
