# Changelog

## Unreleased

- Read KWallet from a shell with no display, such as SSH or a TTY. Before, `kwallet-query` failed to start and the CLI said the wallet was locked.
- Report the keyring command and its exit status without printing its output.
- Add opt-in live tests (`GROKBOT_LIVE=1`) that run `status` and `list` against the signed-in app.
- Report the box state in `status` after waking the box, not before.
- Support Linux sessions on KDE. The CLI reads the app files from `$XDG_CONFIG_HOME/Grok Bot` and the key from KWallet.
- Send the installed app version from `desktop-status.json` as the client version. The backend rejects the old hardcoded `0.30.0` with HTTP 401.
- Authenticate gateway calls with `gatewayPortToken` when `EnsureSandBox` returns no `networkToken`. Without this, `list` and the health check fail with HTTP 404.

## 1.0.1 - 2026-11-07

- Support raw base64 session tokens and the active account in `cursor-accounts`, while retaining legacy scoped-token support.
- Send messages through `SendGrokBotUserMessage` and support reusable message IDs for retries.
- Wait through the initial idle state of queued messages and report unconfirmed chat timeouts explicitly.
- Reject malformed credentials, ambiguous bot selectors, and invalid polling arguments before they cause unintended behavior.
- Return controlled network errors and omit server error text that could contain secrets.
- Add offline regression tests and continuous integration.

## 1.0.0 — 2026-08-17

- First public release of the Grok Bot Agent Skill
- CLI: `status`, `list`, `create`, `update`, `send`, `chat`, `transcript`
- macOS session via Grok Bot desktop app (no third-party Python deps)
