# Security Policy

## Supported versions

Security fixes are intended for the latest published version of Mina Tech Manager.

## Reporting a vulnerability

Please do not publish API keys, passwords, personal information, or exploit details in a public issue.

Report suspected security vulnerabilities privately through GitHub's repository security reporting feature, if it is enabled for this repository. If private reporting is unavailable, contact the repository maintainer through a private channel before sharing technical details publicly.

Include:
- A clear description of the issue and its potential impact.
- The affected version and Windows/Python environment.
- Reproduction steps that do not expose real credentials or personal data.
- Any suggested mitigation, if known.

## Secret handling

- Never commit Gemini API keys, access tokens, passwords, or local configuration files.
- Store personal configuration locally; do not attach real credentials to bug reports.
- If a secret is accidentally committed, revoke or rotate it immediately. Removing it from the latest commit does not invalidate a leaked secret.

## Safe operation

Mina Tech Manager is designed to ask for user approval before cleanup or closing applications. Review proposed actions before approving them.
