# Contributing

Thanks for considering a contribution to ADB Distraction Blocker.

## Before you start

- Check existing issues and pull requests before starting substantial work.
- For behavior changes, describe the Android versions and device model tested.
- Do not include passwords, personal `config.json` files, device serials, or
  other private data in issues, pull requests, or test fixtures.
- Keep changes focused and explain any user-visible behavior changes.

## Development setup

1. Install Python 3.11 or later with Tkinter.
2. Clone the repository and connect an Android test device only when needed.
3. Run `python adb_dashboard.py` to start the source version.
4. Install build tools with `python -m pip install -r requirements-build.txt`
   only when building the Windows executable.

## Validation

Run the unit tests before opening a pull request:

```bat
python -m unittest discover -s tests -v
```

For changes to packaging or the app startup path, also run
`build_windows.bat` on Windows and confirm the executable starts.

## Pull requests

- Explain the problem and the approach.
- Include relevant test results and Android/Windows versions.
- Call out changes to ADB commands or app-state behavior clearly.
- Do not claim a device-specific behavior works unless it has been tested on
  that device.

## Licensing

The supplied project has no project license. Do not assume that opening a pull
request or making a fork grants permission to reuse or redistribute project
code. The bundled Android Platform Tools remain subject to their upstream
license and notice.
