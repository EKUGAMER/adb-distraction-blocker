# ADB Distraction Blocker

A Windows desktop dashboard for temporarily blocking and restoring selected
Android apps over Android Debug Bridge (ADB). The app includes the Windows ADB
executable and asks you to create a local password on first launch.

> **Important:** This tool changes package-manager and app-operations settings on
> your connected phone. Review each confirmation before proceeding. Android
versions and device manufacturers differ, so a command may not be supported on
every device. Keep another way to manage your phone available.

## What it does

The dashboard manages these Android package IDs:

| App | Package ID |
| --- | --- |
| YouTube | `com.google.android.youtube` |
| Chrome | `com.android.chrome` |
| Play Store | `com.android.vending` |
| Discord | `com.discord` |
| Instagram | `com.instagram.android` |

For each package, **Lock Distractions** attempts three actions:

1. Disable the app for Android user 0 with `pm disable-user`.
2. Suspend it with `pm suspend`.
3. Deny background activity with `appops`.

The app manages Android user 0 only; it does not target work profiles or other
Android user profiles. If an app is missing or uses a different package ID, its
commands can fail and the dashboard will show a partial result.

The dashboard reports a complete lock or restore only when all three operations
succeed for each selected app. Partial results are shown in the app-state list
and activity log. **Unlock Apps** attempts to remove the suspension, enable the
app, and allow background activity again. It does not save the previous
app-ops setting; unlocking sets `RUN_ANY_IN_BACKGROUND` to `allow`.

Only one authorized Android device may be connected at a time. When the
dashboard finds multiple devices, it disables actions rather than choosing a
device unpredictably.

## Requirements

- Windows 10 or later (64-bit recommended).
- An Android phone with **Developer options** and **USB debugging** enabled.
- A USB cable and authorization of this computer on the phone.
- For the prebuilt release ZIP: no separate Python or ADB installation is
  needed.
- To run from source: Python 3.11 or later with Tkinter. To build the Windows
  executable, install the pinned build dependency with
  `python -m pip install -r requirements-build.txt`.
- Discord and Instagram entries apply to the standard Android package IDs
  listed above. Device variants or cloned apps may use different package IDs.

## Install and launch the prebuilt app

1. Download and extract `ADB-Distraction-Blocker-Windows.zip`.
2. Run `ADB Distraction Blocker.exe`.
3. On first launch, create and confirm a dashboard password (at least eight
   characters).
4. Connect your phone and accept its **Allow USB debugging?** prompt.
5. Wait for the status indicator to show a connected device.
6. Select **Lock Distractions** and confirm the operation.
7. To restore apps, select **Authenticate**, enter the dashboard password, then
   select **Unlock Apps**.

Use **Refresh** to check the connection manually. The dashboard also checks
the ADB connection periodically.

## Run from source

1. Extract or clone this repository.
2. Connect and authorize your Android phone with USB debugging enabled.
3. Run `launch.bat`, or run `python adb_dashboard.py`.
4. Create a password at first launch and use the dashboard as described above.

The source build uses the bundled Windows Platform Tools when present. If they
are absent, it falls back to an `adb` command available on `PATH`.

## Build the executable and release ZIP

On Windows, install Python and PyInstaller, then run:

```bat
python -m pip install -r requirements-build.txt
build_windows.bat
```

The script creates a standalone, windowed executable at
`dist\ADB Distraction Blocker.exe` and a portable release ZIP at
`release\ADB-Distraction-Blocker-Windows.zip`. The bundled ADB files are
embedded in the executable. The release does not include `config.json`; each
user creates their own password on first launch.

## Tests and continuous integration

Run the unit tests from the project directory:

```bat
python -m unittest discover -s tests -v
```

GitHub Actions runs those tests and builds the Windows executable and ZIP on
pushes and pull requests to `main` or `master`. The generated files are
published as workflow artifacts.

## Password and data

- The password is a local gate for the **Unlock Apps** button. It is intended
  to deter casual unlocking from this dashboard; it does not prevent someone
  with computer access from using ADB or changing local files.
- The app stores a salted PBKDF2-HMAC-SHA-256 hash in `config.json` beside the
  executable (or beside the Python source when running from source). Existing
  SHA-256-only password files are upgraded after the password is successfully
  entered.
- The app stores no plain-text password and makes no network connection.
- This local password is not your GitHub password, Android screen-lock code,
  or a credential requested by the developer.
- Back up `config.json` if you need to preserve your existing password. Delete
  that file to make the app ask you to set a new one.
- Do not publish your personal `config.json`.

## Troubleshooting

**No device connected**

- Confirm USB debugging is enabled and the phone is unlocked.
- Reconnect the cable, accept the authorization prompt, then press **Refresh**.
- Try a data-capable USB cable and a different USB port.

**An action fails or only partially succeeds**

- Read the activity log for the ADB response.
- Some Android builds restrict package suspension or app-ops commands. This
  dashboard does not bypass Android's permissions or device policies.
- The dashboard password only gates the app's restore button; it cannot prevent
  other tools or a user with ADB access from changing app states.
- Reconnect the device and refresh its status before trying again.

**Windows warns about the executable**

The app is locally built and may not have a code-signing certificate. Only run
software you trust; inspect the source and build it yourself if preferred.

## Repository contents

- `adb_dashboard.py` — Tkinter desktop application.
- `build_windows.bat` — builds the standalone executable and release ZIP.
- `requirements-build.txt` — pinned PyInstaller build dependency.
- `tests/` — unit tests for password verification and ADB device selection.
- `.github/workflows/windows-build.yml` — automated Windows test and build.
- `launch.bat` — starts the source version.
- `config.json` — local password data; intentionally excluded from releases and
  version control.
- `platform-tools-latest-windows/platform-tools/` — bundled Android Platform
  Tools, including their upstream `NOTICE.txt`.

## License

The project code is provided under the [MIT License](LICENSE), which allows
people to use, modify, and redistribute it subject to the license terms.

## Third-party software

The bundled Android Platform Tools are provided by the Android Open Source
Project and remain subject to their own upstream terms; the project MIT license
does not replace those terms. See
[`platform-tools-latest-windows/platform-tools/NOTICE.txt`](platform-tools-latest-windows/platform-tools/NOTICE.txt)
and the bundled `source.properties` for the upstream notice and version
information. The Windows release ZIP includes both the project license and the
Android Platform Tools notice.
