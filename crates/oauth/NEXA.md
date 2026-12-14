# Nexa on macOS

The local gateway can opt in to an independent ChatGPT session by setting
`NEXA_CHATGPT_KEYCHAIN=1` in its launch environment. Use the same setting
for login, status and logout commands. This applies only to the default
user configuration directory on macOS. Leave it unset for other profiles.

The gateway reads and refreshes the `openai-codex` item in the macOS
Keychain under `com.soflution.nexa.oauth`. It does not import the Codex CLI
session or reuse a previous JSON token for this provider in this mode.
A missing or inaccessible item requires reconnecting or granting Keychain
access. File-backed stores for other providers remain unchanged.

Switching modes does not migrate or erase previous credentials. Disabling
this option restores the previous storage behavior. Do not copy tokens
between stores or include callback URLs in logs.
