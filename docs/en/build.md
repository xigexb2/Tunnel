# Build from source

[Documentation](README.md) · [简体中文](../zh-cn/build.md)

Install the Rust toolchain pinned by the repository, Node.js 24, and the pnpm version specified in `package.json`. Run these commands from the repository root. [Rust toolchain](../../rust-toolchain.toml) · [Console dependencies](../../web/console/package.json)

```sh
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console build
cargo build --release --locked -p server -p client
```

## Deploy the build outputs

1. Copy `target/release/server` and `deploy/server.yml` into the server deployment directory. Copy `web/console/dist/` into the same relative location under that directory.
2. Copy `target/release/client` and `deploy/client.yml` into the client deployment directory.
3. On Windows, use the corresponding `.exe` files. Fill in each configuration file and start each binary from its deployment directory. [Native startup and directory layout](../../deploy/README.en.md#start-native-binaries)

If you already have binaries or container images, see [Setup](setup.md).
