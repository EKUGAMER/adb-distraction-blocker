# Security policy

## Supported versions

Security reports are welcome for the latest source on the default branch. This
is a small desktop utility and does not currently publish a formal support
window.

## Reporting a vulnerability

Please do not publish passwords, personal `config.json` files, device serials,
or exploitable vulnerability details in a public issue. If GitHub private
vulnerability reporting is enabled for this repository, use that feature.
Otherwise, contact the repository owner privately before sharing sensitive
details. Include the affected version, Windows and Android versions, impact,
and concise reproduction steps.

## Security notes

- The dashboard password is a local convenience gate for the app's restore
  button; it is not an operating-system security boundary.
- A user with local computer access or ADB access can bypass the dashboard.
- Review ADB commands and device prompts before authorizing them.
- Do not commit `config.json`, passwords, signing keys, or device-specific
  identifiers.
