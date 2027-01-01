# Contributing

Thank you for contributing to `ap2p`! All repositories in this project are
licensed under **Apache License 2.0** and provided **"AS IS"** without warranty
of any kind.

## Pull Requests

1. Open an issue first for protocol changes, wire-format additions, or large
   features so we can agree on domain separation, compatibility, and test
   vectors before you spend time implementing them.
2. Keep pull requests focused and small. Separate formatting or doc tweaks from
   functional or cryptographic changes.
3. Follow the project invariants:
   - **No `unsafe` Rust** in `ap2p-core`, `ap2p-wasm`, or `ap2p-ffi`.
   - **White-label core:** never hardcode vendor names, app identifiers, or
     default namespaces. Callers supply `NamespaceConfig`.
   - **No secrets or personal paths:** do not commit keys, tokens, credentials,
     local usernames, or machine-specific absolute paths.
   - **No unreviewed crypto regressions:** wire changes require updates to
     `spec/e2e-v1.md` and deterministic golden vectors in `spec/vectors/`.
   - **MPL-2.0 isolation:** `uniffi*` dependencies belong exclusively in
     `ap2p-ffi`, never in `ap2p-core`, `ap2p-wasm`, or `ap2p-rs`.
4. Add targeted tests for every bug fix or feature and include the exact test
   commands and output in your pull request description.
5. By submitting a pull request, you agree that your contribution is licensed
   under Apache License 2.0 (inbound = outbound), with no additional terms or
   patent claims beyond the license.

## Reporting Bugs and Issues

Please include:
- Repository name, commit SHA or release tag, and language/runtime version.
- OS and architecture (for example, iOS 18 arm64, macOS 15 arm64, Node 22).
- Minimal steps or a failing test case to reproduce the issue.
- Relevant error codes and sanitized logs (never attach room secrets, private
  keys, bearer tokens, or unredacted traffic captures).

## Security Issues

Do **not** open public GitHub issues for suspected security or privacy
vulnerabilities. Follow [SECURITY.md](SECURITY.md) instead.
