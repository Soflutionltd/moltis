# Native Mac gateway

Build Nexa's local gateway from the workspace root with:

```sh
cargo build --locked --release -p moltis --no-default-features --features nexa-native
cargo tree --locked -p moltis --no-default-features --features nexa-native -e normal -f "{p} {f}"
```

The feature graph must contain `moltis-httpd` with `native-api`, `auth-gate` and
`graphql`. It must exclude `moltis-web`, `web-ui`, `bundled-skills` and `zvec`.
Always disable the default features. Cargo features are additive, and a
combined desktop and web build would also activate the web routes.

The GPUI app owns the desktop interface. The server keeps authenticated
RPC, chat, scheduling, external tools, GraphQL POST and subscriptions.
The native Rust routes serve discovery for iPhone and a plain-text sign-in
result in the browser's language. There is no browser console, SPA, static
asset server or embedded script catalog. Existing user-installed tools
remain separate. Avoid depending on the browser dashboard or bundled
skills for local workflows. External services can still require a browser
for authorization.

For the isolated ChatGPT session, follow [the Keychain notes](../oauth/NEXA.md).
The native profile retains third-party libraries such as SQLite, OpenSSL and
llama.cpp. It does not imply a Rust-only dependency tree.
