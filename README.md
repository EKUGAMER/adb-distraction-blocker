# ADB Distraction Blocker

A Windows desktop dashboard for temporarily blocking and restoring selected
Android apps over Android Debug Bridge (ADB). The app includes the Windows ADB
executable, asks you to create a local password on first launch, and includes
an optional Web Safety DNS setting for the Windows laptop.

> **Important:** This tool changes package-manager and app-operations settings on
> your connected phone. Review each confirmation before proceeding. Android
versions and device manufacturers differ, so a command may not be supported on
every device. Keep another way to manage your phone available.

## What it does

Choose which installed packages to manage using the checkboxes. The catalog
includes these common Android apps:

| App | Package ID |
| --- | --- |
| YouTube | `com.google.android.youtube` |
| Chrome | `com.android.chrome` |
| Play Store | `com.android.vending` |
| Discord | `com.discord` |
| Instagram | `com.instagram.android` |
| TikTok | `com.zhiliaoapp.musically` |
| Snapchat | `com.snapchat.android` |
| X | `com.twitter.android` |
| Reddit | `com.reddit.frontpage` |
| Threads | `com.instagram.barcelona` |
| Facebook | `com.facebook.katana` |
| Twitch | `tv.twitch.android.app` |
| Kick | `com.kick.mobile` |
| Netflix | `com.netflix.mediaclient` |
| Telegram | `org.telegram.messenger` |
| Brave | `com.brave.browser` |
| Opera | `com.opera.browser` |
| Opera GX | `com.opera.gx` |
| Firefox | `org.mozilla.firefox` |
| Samsung Internet | `com.sec.android.app.sbrowser` |
| Microsoft Edge | `com.microsoft.emmx` |
| DuckDuckGo | `com.duckduckgo.mobile.android` |
| WhatsApp | `com.whatsapp` |
| Messenger | `com.facebook.orca` |
| Spotify | `com.spotify.music` |
| Roblox | `com.roblox.client` |
| Pinterest | `com.pinterest` |
| LinkedIn | `com.linkedin.android` |

The original five entries remain selected by default; change the selection
before locking to manage a different set. Use **Add package ID** for an installed
app with a different package ID. To find package IDs, connect the phone and run
`adb shell pm list packages`. Custom package IDs must be valid Android package
names.

For each package, **Lock Distractions** attempts three actions:

1. Disable the app for Android user 0 with `pm disable-user`.
2. Suspend it with `pm suspend`.
3. Deny background activity with `appops`.

The app manages Android user 0 only; it does not target work profiles or other
Android user profiles. If an app is missing or uses a different package ID, its
commands can fail and the dashboard will show a partial result.

The dashboard reports a complete lock or restore only when all three operations
succeed for each selected app. Partial results are shown in the app-state list
and activity log. While an app set is locked, selection controls are frozen
until the dashboard password is entered. The password also enables **Unlock
Apps**; the app remembers the exact packages targeted by the lock so selection
changes cannot make it restore the wrong set. **Unlock Apps** attempts to remove
the suspension, enable the app, and allow background activity again. It does
not save the previous app-ops setting; unlocking sets
`RUN_ANY_IN_BACKGROUND` to `allow`.

Instagram Reels and YouTube Shorts are features inside Instagram and YouTube,
not separate Android packages. Blocking either package blocks the whole app.
Safari is not available on Android. Website services such as OnlyFans, Fansly,
and Pornhub cannot be individually blocked by this package manager; if you have
an installed Android app for one of them, add its package ID manually. Blocking
a browser blocks the whole browser, not just selected websites.

Only one authorized Android device may be connected at a time. When the
dashboard finds multiple devices, it disables actions rather than choosing a
device unpredictably.

## Optional Web Safety DNS and website blocks (Windows laptop)

Open **Web Safety** and enable the filter to use Cloudflare Family DNS on the
laptop's physical network adapters and block these exact website hostnames in
the Windows hosts file:

- `seegore.com` and `www.seegore.com`
- `goresee.com` and `www.goresee.com`
- `bestgore.com` and `www.bestgore.com`
- `ync.com` and `www.ync.com`
- `ynt.com` and `www.ynt.com`

Both `ync.com` and `ynt.com` are included because the requested name was
uncertain. This user-provided exact-host list is not a complete list of sites.
The host block remains active until **Restore Settings (Password)** is used;
that action restores saved DNS and removes only the app's marked hosts-file
section. Existing hosts-file content outside that section is preserved.
Restore Web Safety before deleting the app, or its hosts-file entries will remain.
Administrator rights are required. Before changing DNS, the app saves the
existing IPv4 and IPv6 configuration in local `config.json`.
If Web Safety was already enabled before this update, restore it once and enable
it again to add the new website entries.

Cloudflare Family DNS is a domain-level filter, not a content scanner. The
hosts-file list blocks only the exact names above (including `www`); it does not
cover unknown domains, arbitrary subdomains, or gore inside pages, images,
videos, search results, or social-media feeds. Administrator-level changes,
VPNs, and encrypted DNS can bypass the filter. This Windows feature is separate
from **Lock Distractions** and does not filter the connected Android phone. For
stronger household controls, use a standard Windows account and have a trusted
administrator retain the administrator password.

When enabled, DNS domain lookups from Windows are sent to Cloudflare Family.
Review [Cloudflare's 1.1.1.1 privacy policy](https://www.cloudflare.com/privacypolicy/)
before enabling the filter. The feature changes physical adapters only and
does not filter your Android phone or other devices.

## Requirements

- Windows 10 or later (64-bit recommended).
- An Android phone with **Developer options** and **USB debugging** enabled.
- A USB cable and authorization of this computer on the phone.
- Windows administrator permission is required only to enable or restore Web
  Safety DNS and hosts-file settings.
- For the prebuilt release ZIP: no separate Python or ADB installation is
  needed.
- To run from source: Python 3.11 or later with Tkinter. To build the Windows
  executable, install the pinned build dependency with
  `python -m pip install -r requirements-build.txt`.
- Catalog entries apply to the standard Android package IDs listed above.
  Device variants or cloned apps may use different package IDs; use **Add
  package ID** if you know the installed package name.

## Install and launch the prebuilt app

1. Download and extract
   [`ADB-Distraction-Blocker-Windows.zip`](https://github.com/EKUGAMER/adb-distraction-blocker/releases/download/v0.5.0/ADB-Distraction-Blocker-Windows.zip)
   from the [v0.5.0 pre-release](https://github.com/EKUGAMER/adb-distraction-blocker/releases/tag/v0.5.0).
2. Run `ADB Distraction Blocker.exe`.
3. On first launch, create and confirm a dashboard password (at least eight
   characters).
4. Connect your phone and accept its **Allow USB debugging?** prompt.
5. Wait for the status indicator to show a connected device.
6. Select the apps to block, then select **Lock Distractions** and confirm.
7. To restore apps, select **Authenticate**, enter the dashboard password, then
   select **Unlock Apps**.

Use **Refresh** to check the connection manually. The dashboard also checks
the ADB connection periodically. To enable Web Safety, right-click the app,
choose **Run as administrator**, open **Web Safety**, and select **Enable Web
Safety** after reviewing the confirmation. Use **Restore Settings (Password)**
to restore DNS and remove the app-managed website entries. You can run the app
normally for Android app controls.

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

- The password gates the **Unlock Apps** button and changes to a locked
  selection. It deters casual changes from this dashboard; it does not prevent
  someone with computer access from using ADB or changing local files.
- The app stores a salted PBKDF2-HMAC-SHA-256 hash in `config.json` beside the
  executable (or beside the Python source when running from source). Existing
  SHA-256-only password files are upgraded after the password is successfully
  entered.
- The app stores no plain-text password. It does not send your password or
  selections to a server. When Web Safety DNS is enabled, Windows sends domain
  lookups to Cloudflare Family.
- Selected app IDs, custom app IDs, the current lock target, and the DNS
  restore point are saved in the same local configuration file.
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
- The dashboard password cannot prevent other tools or a user with ADB access
  from changing app states.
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
