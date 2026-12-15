# Nexa on macOS

The native Mac build enables `moltis-oauth/nexa-keychain`. On the default
user profile it stores the ChatGPT session in the Data Protection keychain.
The service is `com.soflution.nexa.oauth`, the account is `openai-codex`
and the access group is `TB8CC687M3.com.soflution.nexa`. Other providers
and explicit file stores retain their existing behavior.

Package the gateway as **Nexa**, with an executable named `Nexa` and a
provisioning profile authorizing its Keychain access group. Sign the app
and gateway with the same team and grant both that group. Launch the
gateway as a user agent in the signed-in user's session. Point the phone
tunnel at the same signed executable. Keep the executable name and
group stable across updates. A bare Cargo artifact is unsuitable for
sign-in. Other builds can explicitly opt in with `NEXA_CHATGPT_KEYCHAIN=1`
and need the same signing setup.

A missing item requires signing in with ChatGPT. An entitlement failure
requires fixing the signature and provisioning profile. Never read or
copy a legacy login keychain item, a previous JSON token or the Codex CLI
session to recover access. No legacy credentials are deleted. Do not log
callback URLs. The provider may still request consent in the browser.

## Local check

Run `cargo test --locked -p moltis-oauth --features nexa-keychain`.
For the device check, package the test executable in a signed development
bundle with the same access group. Run the signed executable with
`--ignored --exact storage::tests::signed_keychain_round_trip`.
The test uses a new random account and verifies creation, read, update
and removal without touching the actual ChatGPT entry. Confirm that there
is no password dialog. Repeat after changing signing or provisioning.
