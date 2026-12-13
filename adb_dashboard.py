# -*- coding: utf-8 -*-
"""
ADB Distraction Blocker Dashboard
----------------------------------
A Tkinter desktop app to lock/unlock distracting Android apps via ADB.
The local dashboard password gates app restoration and is never transmitted.
"""

import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import subprocess
import threading
import json
import hashlib
import hmac
import os
import re
import ctypes
import ipaddress
import tempfile
import uuid
from queue import Empty, Queue
import sys
import time
from pathlib import Path

# ── Configuration ────────────────────────────────────────────────────────────

APP_DIR = (
    Path(sys.executable).resolve().parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent
)
RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
CONFIG_FILE = APP_DIR / "config.json"
ADB_EXECUTABLE = (
    RESOURCE_DIR
    / "platform-tools-latest-windows"
    / "platform-tools"
    / "adb.exe"
)
HOSTS_FILE = (
    Path(os.environ.get("SystemRoot", r"C:\Windows"))
    / "System32"
    / "drivers"
    / "etc"
    / "hosts"
)

APP_CATALOG = {
    "com.google.android.youtube": "YouTube",
    "com.android.chrome": "Chrome",
    "com.android.vending": "Play Store",
    "com.discord": "Discord",
    "com.instagram.android": "Instagram",
    "com.zhiliaoapp.musically": "TikTok",
    "com.snapchat.android": "Snapchat",
    "com.twitter.android": "X",
    "com.reddit.frontpage": "Reddit",
    "com.instagram.barcelona": "Threads",
    "com.facebook.katana": "Facebook",
    "tv.twitch.android.app": "Twitch",
    "com.kick.mobile": "Kick",
    "com.netflix.mediaclient": "Netflix",
    "org.telegram.messenger": "Telegram",
    "com.brave.browser": "Brave",
    "com.opera.browser": "Opera",
    "com.opera.gx": "Opera GX",
    "org.mozilla.firefox": "Firefox",
    "com.sec.android.app.sbrowser": "Samsung Internet",
    "com.microsoft.emmx": "Microsoft Edge",
    "com.duckduckgo.mobile.android": "DuckDuckGo",
    "com.whatsapp": "WhatsApp",
    "com.facebook.orca": "Messenger",
    "com.spotify.music": "Spotify",
    "com.roblox.client": "Roblox",
    "com.pinterest": "Pinterest",
    "com.linkedin.android": "LinkedIn",
}
DISTRACTION_APPS = tuple(APP_CATALOG)
APP_LABELS = APP_CATALOG
DEFAULT_SELECTED_APPS = tuple(DISTRACTION_APPS[:5])

POLL_INTERVAL_MS = 3000   # ADB connection check every 3 s
PASSWORD_ITERATIONS = 600_000
PASSWORD_ALGORITHM = "pbkdf2_sha256"
FAMILY_DNS_SERVERS = {
    "IPv4": ("1.1.1.3", "1.0.0.3"),
    "IPv6": ("2606:4700:4700::1113", "2606:4700:4700::1003"),
}
WEB_SAFETY_BLOCKED_DOMAINS = (
    "seegore.com",
    "www.seegore.com",
    "goresee.com",
    "www.goresee.com",
    "bestgore.com",
    "www.bestgore.com",
    "ync.com",
    "www.ync.com",
    "ynt.com",
    "www.ynt.com",
)
HOSTS_BLOCK_START = b"# ADB Distraction Blocker Web Safety - BEGIN"
HOSTS_BLOCK_END = b"# ADB Distraction Blocker Web Safety - END"
HOSTS_NO_FINAL_NEWLINE = b"# ADB Distraction Blocker Web Safety - ORIGINAL HAD NO FINAL NEWLINE"

# ── Color palette (dark theme) ───────────────────────────────────────────────

BG        = "#1a1a2e"
PANEL     = "#16213e"
ACCENT    = "#0f3460"
LOCKED    = "#e94560"
UNLOCKED  = "#4ecca3"
TEXT      = "#eaeaea"
SUBTEXT   = "#a0a0b0"
BTN_LOCK  = "#c0392b"
BTN_UNLOCK= "#27ae60"
BTN_HOVER = "#2ecc71"
WARNING   = "#f39c12"

# ── Helpers ──────────────────────────────────────────────────────────────────

def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def create_password_record(password: str) -> dict:
    salt = os.urandom(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return {
        "password_algorithm": PASSWORD_ALGORITHM,
        "password_iterations": PASSWORD_ITERATIONS,
        "password_salt": salt.hex(),
        "password_hash": password_hash.hex(),
    }


def verify_password(password: str, config: dict) -> bool:
    stored_hash = config.get("password_hash")
    if not isinstance(stored_hash, str):
        return False

    if config.get("password_algorithm") == PASSWORD_ALGORITHM:
        try:
            salt = bytes.fromhex(config["password_salt"])
            iterations = int(config["password_iterations"])
        except (KeyError, TypeError, ValueError):
            return False
        if not 100_000 <= iterations <= 2_000_000:
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations
        ).hex()
        return hmac.compare_digest(candidate, stored_hash)

    if "password_salt" not in config:
        return hmac.compare_digest(sha256(password), stored_hash)
    return False


def is_valid_package_name(package_id: str) -> bool:
    return isinstance(package_id, str) and re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+",
        package_id,
    ) is not None


def normalize_package_ids(values, allowed=None) -> list[str]:
    if not isinstance(values, (list, tuple, set)):
        return []
    normalized = []
    seen = set()
    for package_id in values:
        if (
            is_valid_package_name(package_id)
            and (allowed is None or package_id in allowed)
            and package_id not in seen
        ):
            normalized.append(package_id)
            seen.add(package_id)
    return normalized


def parse_package_list(output: str) -> set[str]:
    return {
        package_id
        for line in output.splitlines()
        if line.startswith("package:")
        for package_id in [line[len("package:"):].strip()]
        if is_valid_package_name(package_id)
    }


def normalize_dns_snapshot(values) -> list[dict]:
    if not isinstance(values, list) or not values or len(values) > 128:
        raise ValueError("The saved DNS restore point is empty or invalid.")

    normalized = []
    seen = set()
    for item in values:
        if not isinstance(item, dict):
            raise ValueError("The saved DNS restore point contains an invalid entry.")
        try:
            interface_guid = str(uuid.UUID(item["interface_guid"]))
            interface_index = int(item["interface_index"])
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise ValueError("The saved DNS restore point has an invalid adapter.") from error

        alias = item.get("interface_alias")
        family = item.get("address_family")
        dns_source = item.get("dns_source")
        addresses = item.get("server_addresses")
        key = (interface_guid, family)
        if (
            not isinstance(alias, str)
            or not alias
            or len(alias) > 256
            or not 1 <= interface_index <= 65535
            or not isinstance(family, str)
            or family not in FAMILY_DNS_SERVERS
            or not isinstance(dns_source, str)
            or dns_source not in {"dhcp", "static"}
            or not isinstance(addresses, list)
            or len(addresses) > 16
            or key in seen
        ):
            raise ValueError("The saved DNS restore point contains invalid settings.")

        valid_addresses = []
        for address in addresses:
            if not isinstance(address, str):
                raise ValueError("The saved DNS restore point contains an invalid DNS address.")
            try:
                parsed_address = ipaddress.ip_address(address)
            except ValueError as error:
                raise ValueError(
                    "The saved DNS restore point contains an invalid DNS address."
                ) from error
            expected_version = 4 if family == "IPv4" else 6
            if parsed_address.version != expected_version:
                raise ValueError(
                    "The saved DNS restore point has an address-family mismatch."
                )
            valid_addresses.append(str(parsed_address))

        seen.add(key)
        normalized.append(
            {
                "interface_guid": interface_guid,
                "interface_index": interface_index,
                "interface_alias": alias,
                "address_family": family,
                "dns_source": dns_source,
                "server_addresses": valid_addresses,
            }
        )
    return normalized


def parse_dns_snapshot(output: str) -> list[dict]:
    try:
        values = json.loads(output)
    except (TypeError, json.JSONDecodeError) as error:
        raise ValueError("Windows returned an unreadable DNS configuration.") from error
    return normalize_dns_snapshot(values)


def prepare_hosts_file_contents(contents: bytes, operation: str) -> bytes:
    if not isinstance(contents, bytes):
        raise ValueError("The Windows hosts file contents are invalid.")
    if operation not in {"filter", "restore"}:
        raise ValueError("Unsupported website-blocking operation.")
    if contents.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in contents:
        raise ValueError(
            "The Windows hosts file uses an unsupported encoding. Convert it to "
            "ANSI or UTF-8 before enabling Web Safety."
        )

    lines = contents.splitlines(keepends=True)
    starts = [
        index for index, line in enumerate(lines)
        if line.rstrip(b"\r\n").strip() == HOSTS_BLOCK_START
    ]
    ends = [
        index for index, line in enumerate(lines)
        if line.rstrip(b"\r\n").strip() == HOSTS_BLOCK_END
    ]
    if not starts and not ends:
        block_range = None
    elif len(starts) == 1 and len(ends) == 1 and starts[0] < ends[0]:
        block_range = (starts[0], ends[0])
    else:
        raise ValueError(
            "The managed website-blocking section in the Windows hosts file "
            "is malformed."
        )

    expected_block = [HOSTS_BLOCK_START]
    for domain in WEB_SAFETY_BLOCKED_DOMAINS:
        encoded_domain = domain.encode("ascii")
        expected_block.extend(
            (b"0.0.0.0 " + encoded_domain, b":: " + encoded_domain)
        )
    expected_block.append(HOSTS_BLOCK_END)

    if block_range is not None:
        start, end = block_range
        existing_block = [
            line.rstrip(b"\r\n").strip() for line in lines[start:end + 1]
        ]
        had_no_final_newline = (
            len(existing_block) > 1
            and existing_block[1] == HOSTS_NO_FINAL_NEWLINE
        )
        expected_existing_block = list(expected_block)
        if had_no_final_newline:
            expected_existing_block.insert(1, HOSTS_NO_FINAL_NEWLINE)
        if existing_block != expected_existing_block:
            raise ValueError(
                "The managed website-blocking section was changed. Review the "
                "hosts file before enabling or restoring Web Safety."
            )
        if operation == "filter":
            return contents
        block_was_final = end == len(lines) - 1
        del lines[start:end + 1]
        if (
            had_no_final_newline
            and block_was_final
            and start > 0
            and lines[start - 1].endswith(b"\r\n")
        ):
            lines[start - 1] = lines[start - 1][:-2]
        return b"".join(lines)

    if operation == "restore":
        return contents

    target_domains = {
        domain.encode("ascii") for domain in WEB_SAFETY_BLOCKED_DOMAINS
    }
    for line in lines:
        fields = line.split(b"#", 1)[0].split()
        if len(fields) < 2:
            continue
        for hostname in fields[1:]:
            if hostname.lower() in target_domains:
                raise ValueError(
                    "The hosts file already has a custom entry for "
                    f"{hostname.decode('ascii')}. Review it before enabling "
                    "Web Safety."
                )

    had_no_final_newline = bool(
        contents and not contents.endswith((b"\n", b"\r"))
    )
    block_lines = list(expected_block)
    if had_no_final_newline:
        block_lines.insert(1, HOSTS_NO_FINAL_NEWLINE)
    block = b"\r\n".join(block_lines) + b"\r\n"
    separator = b"\r\n" if had_no_final_newline else b""
    return contents + separator + block


def _write_windows_hosts_file(contents: bytes):
    temporary_path = None
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".adb-distraction-blocker-",
            suffix=".tmp",
            dir=str(HOSTS_FILE.parent),
        )
        temporary_path = Path(temporary_name)
        with os.fdopen(descriptor, "wb") as hosts_file:
            hosts_file.write(contents)
            hosts_file.flush()
            os.fsync(hosts_file.fileno())
        os.replace(temporary_path, HOSTS_FILE)
    except OSError as error:
        cleanup_error = None
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError as cleanup_failure:
                cleanup_error = cleanup_failure
        if cleanup_error is not None:
            raise RuntimeError(
                f"Could not update the Windows hosts file: {error}. "
                f"Temporary-file cleanup also failed: {cleanup_error}"
            ) from error
        raise RuntimeError(f"Could not update the Windows hosts file: {error}") from error


def _flush_windows_dns_cache():
    try:
        result = subprocess.run(
            ["ipconfig.exe", "/flushdns"],
            capture_output=True,
            text=True,
            timeout=30,
            creationflags=(
                subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            ),
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as error:
        raise RuntimeError(f"Could not refresh the Windows DNS cache: {error}") from error
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()
        raise RuntimeError(
            details or "Windows could not refresh the DNS cache."
        )


def _apply_hosts_file_operation(operation: str) -> tuple[bytes, bool]:
    try:
        original_contents = HOSTS_FILE.read_bytes()
    except OSError as error:
        raise RuntimeError(f"Could not read the Windows hosts file: {error}") from error
    updated_contents = prepare_hosts_file_contents(original_contents, operation)
    if updated_contents == original_contents:
        return original_contents, False

    _write_windows_hosts_file(updated_contents)
    try:
        _flush_windows_dns_cache()
    except (OSError, RuntimeError) as error:
        try:
            _write_windows_hosts_file(original_contents)
            _flush_windows_dns_cache()
        except (OSError, RuntimeError) as rollback_error:
            raise RuntimeError(
                f"Could not update the Windows hosts file: {error}. "
                f"Hosts-file rollback also failed: {rollback_error}"
            ) from error
        raise RuntimeError(
            f"Could not update the Windows hosts file: {error}. "
            "The previous hosts file was restored."
        ) from error
    return original_contents, True


def is_running_as_administrator() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def run_powershell(script: str, input_text: str | None = None) -> str:
    command = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]
    try:
        result = subprocess.run(
            command,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=90,
            creationflags=(
                subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            ),
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as error:
        raise RuntimeError(f"Could not run the Windows DNS command: {error}") from error
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()
        raise RuntimeError(details or "The Windows DNS command failed.")
    return result.stdout.strip()


def read_windows_dns_snapshot() -> list[dict]:
    script = r"""
$ErrorActionPreference = 'Stop'
$snapshot = New-Object 'System.Collections.Generic.List[object]'
$adapters = @(Get-NetAdapter -Physical -IncludeHidden |
    Where-Object { $_.Status -ne 'Disabled' })
if ($adapters.Count -eq 0) {
    throw 'No physical network adapters were found.'
}
foreach ($adapter in $adapters) {
    foreach ($family in @('IPv4', 'IPv6')) {
        $dns = Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex `
            -AddressFamily $family -ErrorAction Stop
        $service = if ($family -eq 'IPv4') { 'Tcpip' } else { 'Tcpip6' }
        $interfaceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\' +
            $service + '\Parameters\Interfaces\{' +
            $adapter.InterfaceGuid.ToString() + '}'
        $staticDns = ''
        if (Test-Path -LiteralPath $interfaceKey) {
            $registrySettings = Get-ItemProperty -LiteralPath $interfaceKey `
                -Name NameServer -ErrorAction SilentlyContinue
            if ($null -ne $registrySettings) {
                $staticDns = [string]$registrySettings.NameServer
            }
        }
        $snapshot.Add([pscustomobject]@{
            interface_guid = $adapter.InterfaceGuid.ToString()
            interface_index = [int]$adapter.ifIndex
            interface_alias = [string]$adapter.Name
            address_family = $family
            dns_source = if ([string]::IsNullOrWhiteSpace($staticDns)) {
                'dhcp'
            } else {
                'static'
            }
            server_addresses = @($dns.ServerAddresses)
        })
    }
}
ConvertTo-Json -InputObject @($snapshot.ToArray()) -Depth 4 -Compress
"""
    return parse_dns_snapshot(run_powershell(script))


def run_windows_dns_operation(snapshot: list[dict], operation: str):
    if operation not in {"filter", "restore"}:
        raise ValueError("Unsupported DNS operation.")
    entries = normalize_dns_snapshot(snapshot)
    script = r"""
$ErrorActionPreference = 'Stop'
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
$mode = [string]$request.operation
if ($mode -notin @('filter', 'restore')) {
    throw 'Unsupported DNS operation.'
}
$changed = New-Object 'System.Collections.Generic.List[object]'
function Invoke-Netsh([string[]]$Arguments) {
    $output = & netsh.exe @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "netsh failed: $($output -join ' ')"
    }
}
function Get-CurrentAdapter($Entry) {
    $guid = [string]$Entry.interface_guid
    $adapter = Get-NetAdapter -IncludeHidden |
        Where-Object { $_.InterfaceGuid.ToString() -eq $guid } |
        Select-Object -First 1
    if ($null -eq $adapter) {
        throw "Network adapter '$($Entry.interface_alias)' is not available."
    }
    return [int]$adapter.ifIndex
}
function Set-FamilyFilter($Entry, [int]$Index) {
    $context = if ($Entry.address_family -eq 'IPv4') { 'ipv4' } else { 'ipv6' }
    $servers = if ($Entry.address_family -eq 'IPv4') {
        @('1.1.1.3', '1.0.0.3')
    } else {
        @('2606:4700:4700::1113', '2606:4700:4700::1003')
    }
    $netshArgs = @(
        'interface'
        $context
        'set'
        'dnsservers'
        "name=$Index"
        'source=static'
        "address=$($servers[0])"
        'register=primary'
        'validate=no'
    )
    Invoke-Netsh $netshArgs
    for ($i = 1; $i -lt $servers.Count; $i++) {
        $netshArgs = @(
            'interface'
            $context
            'add'
            'dnsservers'
            "name=$Index"
            "address=$($servers[$i])"
            "index=$($i + 1)"
            'validate=no'
        )
        Invoke-Netsh $netshArgs
    }
}
function Restore-Family($Entry, [int]$Index) {
    $context = if ($Entry.address_family -eq 'IPv4') { 'ipv4' } else { 'ipv6' }
    if ([string]$Entry.dns_source -eq 'dhcp') {
        $netshArgs = @(
            'interface'
            $context
            'set'
            'dnsservers'
            "name=$Index"
            'source=dhcp'
        )
        Invoke-Netsh $netshArgs
        return
    }
    $servers = @($Entry.server_addresses)
    if ($servers.Count -eq 0) {
        $netshArgs = @(
            'interface'
            $context
            'set'
            'dnsservers'
            "name=$Index"
            'source=static'
            'address=none'
            'register=primary'
            'validate=no'
        )
        Invoke-Netsh $netshArgs
        return
    }
    $netshArgs = @(
        'interface'
        $context
        'set'
        'dnsservers'
        "name=$Index"
        'source=static'
        "address=$($servers[0])"
        'register=primary'
        'validate=no'
    )
    Invoke-Netsh $netshArgs
    for ($i = 1; $i -lt $servers.Count; $i++) {
        $netshArgs = @(
            'interface'
            $context
            'add'
            'dnsservers'
            "name=$Index"
            "address=$($servers[$i])"
            "index=$($i + 1)"
            'validate=no'
        )
        Invoke-Netsh $netshArgs
    }
}
$failure = $null
foreach ($entry in @($request.entries)) {
    try {
        $changed.Add($entry)
        $index = Get-CurrentAdapter $entry
        if ($mode -eq 'filter') {
            Set-FamilyFilter $entry $index
        } else {
            Restore-Family $entry $index
        }
    } catch {
        $failure = $_.Exception.Message
        break
    }
}
if ($failure) {
    $rollbackErrors = New-Object 'System.Collections.Generic.List[string]'
    foreach ($entry in $changed) {
        try {
            $index = Get-CurrentAdapter $entry
            if ($mode -eq 'filter') {
                Restore-Family $entry $index
            } else {
                Set-FamilyFilter $entry $index
            }
        } catch {
            $rollbackErrors.Add($_.Exception.Message)
        }
    }
    if ($rollbackErrors.Count -gt 0) {
        throw "DNS operation failed: $failure. Rollback also failed: $($rollbackErrors -join '; ')"
    }
    throw "DNS operation failed: $failure. Changes were rolled back."
}
"""
    def apply_dns_settings(mode: str):
        request = json.dumps({"operation": mode, "entries": entries})
        run_powershell(script, request)

    if operation == "filter":
        original_hosts, hosts_changed = _apply_hosts_file_operation("filter")
        try:
            apply_dns_settings("filter")
        except (OSError, RuntimeError, ValueError) as error:
            if hosts_changed:
                try:
                    _write_windows_hosts_file(original_hosts)
                    _flush_windows_dns_cache()
                except (OSError, RuntimeError) as rollback_error:
                    raise RuntimeError(
                        f"DNS filtering failed: {error}. Website-block rollback "
                        f"also failed: {rollback_error}"
                    ) from error
            raise
        return

    apply_dns_settings("restore")
    try:
        _apply_hosts_file_operation("restore")
    except (OSError, RuntimeError, ValueError) as error:
        try:
            apply_dns_settings("filter")
        except (OSError, RuntimeError, ValueError) as rollback_error:
            raise RuntimeError(
                f"DNS restoration failed: {error}. Reapplying the Web Safety "
                f"filter also failed: {rollback_error}"
            ) from error
        raise RuntimeError(
            "The previous DNS settings were restored, but the website block "
            f"could not be removed. Web Safety DNS was reapplied. {error}"
        ) from error


def load_config() -> dict:
    if CONFIG_FILE.exists():
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_config(data: dict):
    temporary_file = CONFIG_FILE.with_suffix(".tmp")
    with open(temporary_file, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(temporary_file, CONFIG_FILE)


def run_adb(*args, timeout=8, serial: str | None = None) -> tuple[bool, str]:
    """Run an adb command. Returns (success, output)."""
    adb = str(ADB_EXECUTABLE) if ADB_EXECUTABLE.is_file() else "adb"
    cmd = [adb]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
        )
        output = (result.stdout + result.stderr).strip()
        return result.returncode == 0, output
    except FileNotFoundError:
        return False, "Bundled ADB was not found and no 'adb' command is available on PATH"
    except subprocess.TimeoutExpired:
        return False, "adb command timed out"
    except OSError as e:
        return False, str(e)


def parse_adb_devices(output: str) -> tuple[bool, str]:
    """Accept exactly one authorized device and return its serial."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    entries = []
    for line in lines[1:]:
        fields = line.split()
        if len(fields) >= 2:
            entries.append(fields)
    if len(entries) > 1:
        return False, "Multiple devices found. Disconnect all but one device."
    if not entries:
        return False, "No device connected"

    serial, state = entries[0][0], entries[0][1]
    if state == "device":
        return True, serial
    if state == "unauthorized":
        return False, "Device is unauthorized. Accept the USB debugging prompt on the phone."
    if state == "offline":
        return False, "Device is offline. Reconnect it and refresh the status."
    return False, f"ADB reports device state '{state}'."


def check_device_connected() -> tuple[bool, str]:
    """Returns (connected, device_id_or_message)."""
    ok, out = run_adb("devices")
    if not ok:
        return False, out
    return parse_adb_devices(out)


# ── Password setup dialog (first run) ────────────────────────────────────────

class PasswordSetupDialog(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.title("Set Dashboard Password")
        self.configure(bg=BG)
        self.resizable(False, False)
        self.grab_set()

        self.result = None

        tk.Label(self, text="🔐 Create Your Dashboard Password",
                 font=("Segoe UI", 13, "bold"), bg=BG, fg=TEXT).pack(pady=(20, 4))
        tk.Label(
            self,
            text="This local password gates app restores and DNS settings; it is never sent anywhere.",
            font=("Segoe UI", 9), bg=BG, fg=SUBTEXT,
        ).pack(pady=(0, 16))

        frame = tk.Frame(self, bg=BG)
        frame.pack(padx=30, fill="x")

        tk.Label(frame, text="New Password:", bg=BG, fg=TEXT,
                 font=("Segoe UI", 10)).grid(row=0, column=0, sticky="w", pady=4)
        self.pw1 = tk.Entry(frame, show="●", bg=PANEL, fg=TEXT, insertbackground=TEXT,
                            relief="flat", font=("Segoe UI", 10), width=28)
        self.pw1.grid(row=0, column=1, padx=(8, 0), pady=4)

        tk.Label(frame, text="Confirm Password:", bg=BG, fg=TEXT,
                 font=("Segoe UI", 10)).grid(row=1, column=0, sticky="w", pady=4)
        self.pw2 = tk.Entry(frame, show="●", bg=PANEL, fg=TEXT, insertbackground=TEXT,
                            relief="flat", font=("Segoe UI", 10), width=28)
        self.pw2.grid(row=1, column=1, padx=(8, 0), pady=4)

        self.error_label = tk.Label(self, text="", bg=BG, fg=LOCKED,
                                    font=("Segoe UI", 9))
        self.error_label.pack(pady=(4, 0))

        tk.Button(self, text="Save Password", command=self._save,
                  bg=BTN_UNLOCK, fg="white", font=("Segoe UI", 10, "bold"),
                  relief="flat", padx=20, pady=8, cursor="hand2").pack(pady=16)

        self.pw1.focus()
        self.bind("<Return>", lambda e: self._save())

    def _save(self):
        p1, p2 = self.pw1.get(), self.pw2.get()
        if len(p1) < 8:
            self.error_label.config(text="Password must be at least 8 characters.")
            return
        if p1 != p2:
            self.error_label.config(text="Passwords do not match.")
            return
        self.result = create_password_record(p1)
        self.destroy()


class WebSafetyDialog(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.app = parent
        self.title("Web Safety")
        self.configure(bg=BG)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        self.geometry("560x470")

        tk.Label(
            self,
            text="🌐  Web Safety Filter",
            font=("Segoe UI", 15, "bold"),
            bg=BG,
            fg=TEXT,
        ).pack(pady=(20, 8))
        tk.Label(
            self,
            text=(
                "Cloudflare Family DNS plus an exact-domain block for the "
                "listed websites."
            ),
            font=("Segoe UI", 9),
            bg=BG,
            fg=SUBTEXT,
            wraplength=500,
            justify="center",
        ).pack(padx=24, pady=(0, 12))

        warning = (
            "This changes DNS on physical network adapters and requires Windows "
            "administrator rights. Domain lookups will be sent to Cloudflare. "
            "The app also adds the listed websites to the Windows hosts file. "
            "This cannot detect gore inside pages or media, block other hostnames, "
            "or prevent administrator, VPN, and encrypted-DNS bypasses. Restore "
            "before deleting the app so its hosts-file entries are removed."
        )
        tk.Label(
            self,
            text=warning,
            font=("Segoe UI", 9),
            bg=PANEL,
            fg=WARNING,
            wraplength=500,
            justify="left",
            padx=14,
            pady=12,
        ).pack(fill="x", padx=22, pady=(0, 10))
        tk.Label(
            self,
            text=(
                "Your DNS settings are saved in local config.json before changes. "
                "The app removes only its own marked hosts-file entries on restore. "
                "Enter your dashboard password to restore."
            ),
            font=("Segoe UI", 9),
            bg=BG,
            fg=SUBTEXT,
            wraplength=500,
            justify="left",
        ).pack(fill="x", padx=24, pady=(0, 10))

        self.status_label = tk.Label(
            self, text="", font=("Segoe UI", 9, "bold"), bg=BG, fg=TEXT,
            wraplength=500, justify="left",
        )
        self.status_label.pack(fill="x", padx=24, pady=(0, 8))

        buttons = tk.Frame(self, bg=BG)
        buttons.pack(fill="x", padx=22, pady=(4, 18))
        self.enable_button = tk.Button(
            buttons,
            text="Enable Web Safety",
            command=self._enable_filter,
            bg=BTN_LOCK,
            fg="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=14,
            pady=9,
            cursor="hand2",
        )
        self.enable_button.pack(side="left", expand=True, fill="x", padx=(0, 6))
        self.restore_button = tk.Button(
            buttons,
            text="Restore Settings (Password)",
            command=self._restore_dns,
            bg=ACCENT,
            fg=SUBTEXT,
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=14,
            pady=9,
            cursor="hand2",
        )
        self.restore_button.pack(side="left", expand=True, fill="x", padx=(6, 0))
        tk.Button(
            self,
            text="Close",
            command=self._close,
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI", 9),
            relief="flat",
            padx=14,
            pady=5,
            cursor="hand2",
        ).pack(pady=(0, 12))

        self.protocol("WM_DELETE_WINDOW", self._close)
        self._refresh_state()

    def _refresh_state(self):
        backup = self.app.config_data.get("dns_filter_backup")
        if backup is not None:
            try:
                normalize_dns_snapshot(backup)
            except ValueError as error:
                self.status_label.config(
                    text=f"Saved DNS restore point is invalid: {error}",
                    fg=LOCKED,
                )
                self.enable_button.config(state="disabled")
                self.restore_button.config(state="disabled")
                return
            self.status_label.config(
                text=(
                    "A restore point is saved. If Web Safety was enabled before "
                    "this update, restore once and enable again to install the "
                    "listed website blocks."
                ),
                fg=WARNING,
            )
            self.enable_button.config(state="disabled")
            self.restore_button.config(state="normal")
        else:
            self.status_label.config(
                text="Web Safety is not enabled by this app.",
                fg=SUBTEXT,
            )
            self.enable_button.config(state="normal")
            self.restore_button.config(state="disabled")

        if self.app._dns_operation_running:
            self.enable_button.config(state="disabled", text="Working…")
            self.restore_button.config(state="disabled", text="Working…")
        else:
            self.enable_button.config(text="Enable Web Safety")
            self.restore_button.config(text="Restore Settings (Password)")

    def _enable_filter(self):
        if os.name != "nt":
            messagebox.showerror(
                "Windows Required",
                "The DNS feature is available only on Windows.",
                parent=self,
            )
            return
        if not is_running_as_administrator():
            messagebox.showwarning(
                "Administrator Permission Required",
                "Close the app, then right-click it and choose 'Run as administrator' "
                "before enabling or restoring DNS.",
                parent=self,
            )
            return
        if self.app.config_data.get("dns_filter_backup") is not None:
            self._refresh_state()
            return
        if not messagebox.askyesno(
            "Confirm DNS Change",
            "This will set Cloudflare Family DNS on physical network adapters "
            "for IPv4 and IPv6, and add exact entries for seegore.com, goresee.com, "
            "bestgore.com, ync.com, and ynt.com (including their www hostnames) "
            "to the Windows hosts file. The previous DNS settings are saved first. "
            "Cloudflare will receive DNS lookups. This does not scan page/media "
            "content or guarantee blocking of other hostnames. Continue?",
            parent=self,
        ):
            return
        self.app._start_dns_filter(self)

    def _restore_dns(self):
        if os.name != "nt":
            messagebox.showerror(
                "Windows Required",
                "The DNS feature is available only on Windows.",
                parent=self,
            )
            return
        if not is_running_as_administrator():
            messagebox.showwarning(
                "Administrator Permission Required",
                "Close the app, then right-click it and choose 'Run as administrator' "
                "before restoring DNS.",
                parent=self,
            )
            return
        if self.app.config_data.get("dns_filter_backup") is None:
            self._refresh_state()
            return
        password = simpledialog.askstring(
            "Restore DNS",
            "Enter your dashboard password to restore DNS and remove this app's "
            "website-blocking entries:",
            show="●",
            parent=self,
        )
        if password is None:
            return
        if not verify_password(password, self.app.config_data):
            messagebox.showerror(
                "Wrong Password",
                "Incorrect dashboard password. DNS settings were not changed.",
                parent=self,
            )
            return
        if self.app.config_data.get("password_algorithm") != PASSWORD_ALGORITHM:
            self.app.config_data.update(create_password_record(password))
            try:
                save_config(self.app.config_data)
            except OSError as error:
                messagebox.showerror(
                    "Settings Not Saved",
                    f"Could not update config.json:\n{error}",
                    parent=self,
                )
                return
        self.app._start_dns_restore(self)

    def _close(self):
        if self.app._dns_operation_running:
            return
        self.destroy()


# ── Main Application ──────────────────────────────────────────────────────────

class ADBDashboard(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("ADB Distraction Blocker")
        self.configure(bg=BG)
        self.resizable(True, True)
        self.minsize(620, 650)
        self._center_window(700, 780)

        self.config_data = load_config()

        # First-run: set a password
        if "password_hash" not in self.config_data:
            self._first_run_setup()
            if "password_hash" not in self.config_data:
                self.destroy()
                return

        # State
        self._device_connected = False
        self._device_id = ""
        self._unlock_authenticated = False
        self._lock_in_progress = False
        self._unlock_in_progress = False
        self._app_states: dict[str, dict[str, bool]] = {}
        self._ui_events = Queue()
        self._status_check_running = False
        self._dns_operation_running = False
        self._dns_dialog = None
        self._last_app_refresh_error = ""
        self._custom_app_ids = set(
            normalize_package_ids(self.config_data.get("custom_apps"))
        ) - set(APP_CATALOG)
        self.app_labels = dict(APP_CATALOG)
        for package_id in sorted(self._custom_app_ids):
            self.app_labels[package_id] = package_id
        self._locked_apps = normalize_package_ids(
            self.config_data.get("locked_apps")
        )
        for package_id in self._locked_apps:
            self.app_labels.setdefault(package_id, package_id)
        self._app_packages = list(self.app_labels)
        saved_selection = self.config_data.get("selected_apps")
        if isinstance(saved_selection, (list, tuple, set)):
            self._selected_apps = set(
                normalize_package_ids(saved_selection, self.app_labels)
            )
        else:
            self._selected_apps = set(DEFAULT_SELECTED_APPS)
        self._selected_apps.update(self._locked_apps)
        self._selection_vars: dict[str, tk.BooleanVar] = {}
        self._selection_buttons: dict[str, tk.Checkbutton] = {}

        self._build_ui()
        self.after(100, self._process_ui_events)
        self._start_status_polling()

    # ── First-run ────────────────────────────────────────────────────────────

    def _first_run_setup(self):
        dialog = PasswordSetupDialog(self)
        self.wait_window(dialog)
        if dialog.result:
            self.config_data.update(dialog.result)
            save_config(self.config_data)

    # ── Window helpers ────────────────────────────────────────────────────────

    def _center_window(self, w, h):
        self.update_idletasks()
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        x = (sw - w) // 2
        y = (sh - h) // 2
        self.geometry(f"{w}x{h}+{x}+{y}")

    # ── UI ────────────────────────────────────────────────────────────────────

    def _build_ui(self):
        # Header
        header = tk.Frame(self, bg=ACCENT, pady=16)
        header.pack(fill="x")
        tk.Label(header, text="📱  ADB Distraction Blocker",
                 font=("Segoe UI", 16, "bold"), bg=ACCENT, fg=TEXT).pack()
        tk.Label(header, text="Lock distracting apps on your Android phone",
                 font=("Segoe UI", 9), bg=ACCENT, fg=SUBTEXT).pack()

        # Status bar
        status_frame = tk.Frame(self, bg=PANEL, pady=10)
        status_frame.pack(fill="x", padx=0)

        tk.Label(status_frame, text="ADB Status:", font=("Segoe UI", 10, "bold"),
                 bg=PANEL, fg=TEXT).pack(side="left", padx=(16, 6))

        self._status_dot = tk.Label(status_frame, text="●", font=("Segoe UI", 14),
                                    bg=PANEL, fg=WARNING)
        self._status_dot.pack(side="left")

        self._status_label = tk.Label(status_frame, text="Checking…",
                                      font=("Segoe UI", 10), bg=PANEL, fg=SUBTEXT)
        self._status_label.pack(side="left", padx=(4, 0))

        self._refresh_btn = tk.Button(status_frame, text="⟳ Refresh",
                                      command=self._check_status_now,
                                      bg=ACCENT, fg=TEXT, font=("Segoe UI", 9),
                                      relief="flat", padx=10, pady=3, cursor="hand2")
        self._refresh_btn.pack(side="right", padx=16)

        self._web_safety_btn = tk.Button(
            status_frame,
            text="🌐 Web Safety",
            command=self._open_web_safety,
            bg=ACCENT,
            fg=TEXT,
            font=("Segoe UI", 9),
            relief="flat",
            padx=10,
            pady=3,
            cursor="hand2",
        )
        self._web_safety_btn.pack(side="right", padx=(0, 8))

        # Selectable app catalog
        apps_outer = tk.Frame(self, bg=BG, pady=8)
        apps_outer.pack(fill="both", expand=True, padx=20)

        apps_heading = tk.Frame(apps_outer, bg=BG)
        apps_heading.pack(fill="x", pady=(2, 6))
        tk.Label(apps_heading, text="Choose apps to block",
                 font=("Segoe UI", 11, "bold"), bg=BG, fg=TEXT).pack(side="left")
        self._add_app_btn = tk.Button(
            apps_heading, text="Add package ID", command=self._add_custom_app,
            bg=PANEL, fg=TEXT, font=("Segoe UI", 9), relief="flat",
            padx=10, pady=4, cursor="hand2",
        )
        self._add_app_btn.pack(side="right")

        tk.Label(
            apps_outer,
            text="Select installed apps. Reels and Shorts are part of Instagram and YouTube.",
            font=("Segoe UI", 8), bg=BG, fg=SUBTEXT, anchor="w",
        ).pack(fill="x", pady=(0, 5))

        list_frame = tk.Frame(apps_outer, bg=BG)
        list_frame.pack(fill="both", expand=True)
        app_scroll = ttk.Scrollbar(list_frame, orient="vertical")
        app_scroll.pack(side="right", fill="y")
        self._app_canvas = tk.Canvas(
            list_frame, bg=BG, highlightthickness=0, height=230,
            yscrollcommand=app_scroll.set,
        )
        self._app_canvas.pack(side="left", fill="both", expand=True)
        app_scroll.config(command=self._app_canvas.yview)
        self._app_rows_frame = tk.Frame(self._app_canvas, bg=BG)
        self._app_canvas_window = self._app_canvas.create_window(
            (0, 0), window=self._app_rows_frame, anchor="nw"
        )
        self._app_rows_frame.bind(
            "<Configure>",
            lambda _event: self._app_canvas.configure(
                scrollregion=self._app_canvas.bbox("all")
            ),
        )
        self._app_canvas.bind(
            "<Configure>",
            lambda event: self._app_canvas.itemconfigure(
                self._app_canvas_window, width=event.width
            ),
        )
        self._app_state_labels: dict[str, tk.Label] = {}
        for package_id in self._app_packages:
            self._add_app_row(package_id)

        # Separator
        ttk.Separator(self, orient="horizontal").pack(fill="x", padx=20, pady=14)

        # Action buttons
        btn_frame = tk.Frame(self, bg=BG)
        btn_frame.pack(fill="x", padx=20)

        self._lock_btn = tk.Button(
            btn_frame,
            text="🔒  Lock Distractions",
            command=self._lock_apps,
            bg=BTN_LOCK, fg="white",
            font=("Segoe UI", 12, "bold"),
            relief="flat", padx=20, pady=14,
            cursor="hand2", width=20,
        )
        self._lock_btn.pack(side="left", expand=True, fill="x", padx=(0, 8))

        self._unlock_btn = tk.Button(
            btn_frame,
            text="🔓  Unlock Apps",
            command=self._unlock_apps,
            bg=ACCENT, fg=SUBTEXT,
            font=("Segoe UI", 12, "bold"),
            relief="flat", padx=20, pady=14,
            cursor="hand2", width=20,
            state="disabled",
        )
        self._unlock_btn.pack(side="right", expand=True, fill="x", padx=(8, 0))

        # Auth row
        auth_frame = tk.Frame(self, bg=BG, pady=4)
        auth_frame.pack(fill="x", padx=20)

        self._auth_label = tk.Label(
            auth_frame,
            text="🔑 Authenticate to unlock apps or edit a locked selection",
            font=("Segoe UI", 9), bg=BG, fg=SUBTEXT,
        )
        self._auth_label.pack(side="left")

        self._auth_btn = tk.Button(
            auth_frame, text="Authenticate",
            command=self._authenticate,
            bg=PANEL, fg=TEXT,
            font=("Segoe UI", 9), relief="flat",
            padx=10, pady=4, cursor="hand2",
        )
        self._auth_btn.pack(side="right")

        # Log box
        ttk.Separator(self, orient="horizontal").pack(fill="x", padx=20, pady=(12, 0))

        log_frame = tk.Frame(self, bg=BG, pady=8)
        log_frame.pack(fill="both", expand=True, padx=20, pady=(0, 10))

        tk.Label(log_frame, text="Activity Log", font=("Segoe UI", 10, "bold"),
                 bg=BG, fg=TEXT).pack(anchor="w")

        log_scroll = tk.Scrollbar(log_frame)
        log_scroll.pack(side="right", fill="y")

        self._log_box = tk.Text(
            log_frame, height=7, bg=PANEL, fg=UNLOCKED,
            font=("Consolas", 9), relief="flat",
            yscrollcommand=log_scroll.set,
            state="disabled", wrap="word",
        )
        self._log_box.pack(fill="both", expand=True)
        log_scroll.config(command=self._log_box.yview)

        # Footer
        footer = tk.Frame(self, bg=ACCENT, pady=6)
        footer.pack(fill="x", side="bottom")
        chg_pw_lbl = tk.Label(footer, text="⚙  Change Password",
                              font=("Segoe UI", 9, "underline"), bg=ACCENT, fg=SUBTEXT,
                              cursor="hand2")
        chg_pw_lbl.pack(side="left", padx=12)
        chg_pw_lbl.bind("<Button-1>", lambda e: self._change_password())
        tk.Label(footer, text="Requires USB Debugging enabled",
                 font=("Segoe UI", 9), bg=ACCENT, fg=SUBTEXT).pack(side="right", padx=12)

        self._update_selection_controls()
        self._refresh_action_buttons()

    def _open_web_safety(self):
        if self._dns_dialog is not None and self._dns_dialog.winfo_exists():
            self._dns_dialog.lift()
            self._dns_dialog.focus_force()
            return
        self._dns_dialog = WebSafetyDialog(self)

    def _start_dns_filter(self, dialog: WebSafetyDialog):
        if self._dns_operation_running:
            return
        if self.config_data.get("dns_filter_backup") is not None:
            dialog._refresh_state()
            return
        self._dns_operation_running = True
        dialog._refresh_state()
        threading.Thread(
            target=self._do_dns_filter,
            daemon=True,
        ).start()

    def _do_dns_filter(self):
        backup = None
        saved = False
        try:
            backup = read_windows_dns_snapshot()
            self.config_data["dns_filter_backup"] = backup
            try:
                save_config(self.config_data)
            except OSError:
                self.config_data.pop("dns_filter_backup", None)
                raise
            saved = True
            run_windows_dns_operation(backup, "filter")
            self._ui_events.put(
                (
                    self._finish_dns_operation,
                    (
                        True,
                        "Web Safety DNS and the listed website blocks are enabled.",
                    ),
                )
            )
        except (OSError, RuntimeError, ValueError) as error:
            if backup is not None and not saved:
                self.config_data.pop("dns_filter_backup", None)
            detail = str(error)
            if saved:
                detail = (
                    "DNS setup did not complete. The saved restore point was kept "
                    f"so you can retry restoration. {detail}"
                )
            self._ui_events.put(
                (self._finish_dns_operation, (False, detail))
            )

    def _start_dns_restore(self, dialog: WebSafetyDialog):
        if self._dns_operation_running:
            return
        backup = self.config_data.get("dns_filter_backup")
        try:
            normalized = normalize_dns_snapshot(backup)
        except ValueError as error:
            messagebox.showerror("DNS Restore Point Error", str(error), parent=dialog)
            return
        self._dns_operation_running = True
        dialog._refresh_state()
        threading.Thread(
            target=self._do_dns_restore,
            args=(normalized,),
            daemon=True,
        ).start()

    def _do_dns_restore(self, backup: list[dict]):
        try:
            run_windows_dns_operation(backup, "restore")
            self.config_data.pop("dns_filter_backup", None)
            try:
                save_config(self.config_data)
            except OSError as error:
                self.config_data["dns_filter_backup"] = backup
                raise RuntimeError(
                    "DNS was restored, but the saved restore point could not be "
                    f"cleared from config.json: {error}"
                ) from error
            self._ui_events.put(
                (
                    self._finish_dns_operation,
                    (
                        True,
                        "The previous DNS settings were restored and this app's "
                        "website-blocking entries were removed.",
                    ),
                )
            )
        except (OSError, RuntimeError, ValueError) as error:
            self._ui_events.put(
                (
                    self._finish_dns_operation,
                    (
                        False,
                        f"DNS restoration failed. The restore point was kept. {error}",
                    ),
                )
            )

    def _finish_dns_operation(self, succeeded: bool, message: str):
        self._dns_operation_running = False
        self._log(message, color=UNLOCKED if succeeded else LOCKED)
        if self._dns_dialog is not None and self._dns_dialog.winfo_exists():
            self._dns_dialog._refresh_state()
        if succeeded:
            messagebox.showinfo("Web Safety DNS", message, parent=self)
        else:
            messagebox.showerror("Web Safety DNS", message, parent=self)

    def _add_app_row(self, package_id: str):
        row = tk.Frame(self._app_rows_frame, bg=PANEL, pady=5, padx=8)
        row.pack(fill="x", pady=2)

        selected = tk.BooleanVar(value=package_id in self._selected_apps)
        self._selection_vars[package_id] = selected
        checkbox = tk.Checkbutton(
            row,
            text=self.app_labels[package_id],
            variable=selected,
            command=lambda pkg=package_id: self._on_app_selection_changed(pkg),
            font=("Segoe UI", 9, "bold"),
            bg=PANEL, fg=TEXT, activebackground=PANEL, activeforeground=TEXT,
            selectcolor=ACCENT, anchor="w", width=16, relief="flat",
            highlightthickness=0, cursor="hand2",
        )
        checkbox.pack(side="left")
        self._selection_buttons[package_id] = checkbox

        tk.Label(
            row, text=package_id, font=("Segoe UI", 8),
            bg=PANEL, fg=SUBTEXT, anchor="w",
        ).pack(side="left", fill="x", expand=True, padx=(4, 8))
        status = tk.Label(
            row, text="Connect device", font=("Segoe UI", 8, "bold"),
            bg=PANEL, fg=WARNING, anchor="e",
        )
        status.pack(side="right")
        self._app_state_labels[package_id] = status

    def _save_app_configuration(self) -> bool:
        self.config_data["selected_apps"] = sorted(self._selected_apps)
        self.config_data["custom_apps"] = sorted(self._custom_app_ids)
        self.config_data["locked_apps"] = list(self._locked_apps)
        try:
            save_config(self.config_data)
        except OSError as error:
            self._log(f"Could not save app settings: {error}", color=LOCKED)
            messagebox.showerror(
                "Settings Not Saved",
                f"Could not save the app selections to config.json:\n{error}",
                parent=self,
            )
            return False
        return True

    def _on_app_selection_changed(self, package_id: str):
        if self._lock_in_progress or self._unlock_in_progress or (
            self._locked_apps and not self._unlock_authenticated
        ):
            self._selection_vars[package_id].set(
                package_id in self._selected_apps
            )
            return

        was_selected = package_id in self._selected_apps
        if self._selection_vars[package_id].get():
            self._selected_apps.add(package_id)
        else:
            self._selected_apps.discard(package_id)

        if not self._save_app_configuration():
            if was_selected:
                self._selected_apps.add(package_id)
            else:
                self._selected_apps.discard(package_id)
            self._selection_vars[package_id].set(was_selected)
        self._update_selection_controls()
        self._refresh_action_buttons()

    def _add_custom_app(self):
        package_id = simpledialog.askstring(
            "Add Android app",
            "Enter the installed app's Android package ID (not a website address):",
            parent=self,
        )
        if package_id is None:
            return
        package_id = package_id.strip()
        if not is_valid_package_name(package_id):
            messagebox.showerror(
                "Invalid Package ID",
                "Enter a package ID such as com.example.app.",
                parent=self,
            )
            return
        if package_id in self.app_labels:
            messagebox.showinfo(
                "Already Added",
                f"{self.app_labels[package_id]} is already in the app list.",
                parent=self,
            )
            return

        self._custom_app_ids.add(package_id)
        self.app_labels[package_id] = package_id
        self._app_packages.append(package_id)
        if not self._save_app_configuration():
            self._custom_app_ids.discard(package_id)
            self.app_labels.pop(package_id, None)
            self._app_packages.remove(package_id)
            return

        self._add_app_row(package_id)
        self._update_selection_controls()
        self._log(f"Added custom app package: {package_id}")

    def _update_selection_controls(self):
        locked_without_auth = bool(self._locked_apps) and not self._unlock_authenticated
        controls_locked = (
            self._lock_in_progress or self._unlock_in_progress or locked_without_auth
        )
        for package_id, checkbox in self._selection_buttons.items():
            installed = self._app_states.get(package_id, {}).get("installed")
            unavailable = (
                self._device_connected
                and installed is False
                and package_id not in self._selected_apps
            )
            checkbox.config(
                state="disabled" if controls_locked or unavailable else "normal"
            )
        self._add_app_btn.config(
            state="disabled" if controls_locked else "normal"
        )

    def _refresh_action_buttons(self):
        if not hasattr(self, "_lock_btn"):
            return
        lock_enabled = (
            self._device_connected
            and not self._locked_apps
            and not self._lock_in_progress
            and not self._unlock_in_progress
        )
        unlock_enabled = (
            self._device_connected
            and self._unlock_authenticated
            and bool(self._locked_apps or self._selected_apps)
            and not self._lock_in_progress
            and not self._unlock_in_progress
        )
        self._lock_btn.config(
            state="normal" if lock_enabled else "disabled"
        )
        self._unlock_btn.config(
            state="normal" if unlock_enabled else "disabled",
            bg=BTN_UNLOCK if unlock_enabled else ACCENT,
            fg="white" if unlock_enabled else SUBTEXT,
        )

    # ── Logging ───────────────────────────────────────────────────────────────

    def _log(self, msg: str, color: str = UNLOCKED):
        timestamp = time.strftime("%H:%M:%S")
        self._log_box.config(state="normal")
        self._log_box.insert("end", f"[{timestamp}] {msg}\n")
        self._log_box.tag_add(f"col_{time.time()}", "end-2l", "end-1l")
        self._log_box.see("end")
        self._log_box.config(state="disabled")

    # ── ADB status polling ────────────────────────────────────────────────────

    def _start_status_polling(self):
        self._check_status_now()

    def _check_status_now(self):
        if self._status_check_running:
            return
        self._status_check_running = True
        self._status_label.config(text="Checking…", fg=SUBTEXT)
        self._status_dot.config(fg=WARNING)
        threading.Thread(target=self._do_status_check, daemon=True).start()

    def _do_status_check(self):
        connected, info = check_device_connected()
        self._ui_events.put((self._complete_status_check, (connected, info)))

    def _complete_status_check(self, connected: bool, info: str):
        self._status_check_running = False
        self._update_status_ui(connected, info)
        self.after(POLL_INTERVAL_MS, self._check_status_now)

    def _process_ui_events(self):
        while True:
            try:
                callback, args = self._ui_events.get_nowait()
            except Empty:
                break
            callback(*args)
        self.after(100, self._process_ui_events)

    def _update_status_ui(self, connected: bool, info: str):
        self._device_connected = connected
        if connected:
            if self._device_id and self._device_id != info:
                self._reset_unlock_authentication()
            self._device_id = info
            self._status_dot.config(fg=UNLOCKED)
            self._status_label.config(
                text=f"Connected · {info}", fg=UNLOCKED
            )
            self._refresh_action_buttons()
            self._update_selection_controls()
            self._refresh_app_states()
        else:
            self._device_id = ""
            self._reset_unlock_authentication()
            self._status_dot.config(fg=LOCKED)
            self._status_label.config(text=info, fg=LOCKED)
            self._refresh_action_buttons()
            for lbl in self._app_state_labels.values():
                lbl.config(text="Connect device", fg=WARNING)
            self._update_selection_controls()

    # ── App state refresh ─────────────────────────────────────────────────────

    def _refresh_app_states(self):
        threading.Thread(
            target=self._do_refresh_app_states,
            args=(self._device_id,),
            daemon=True,
        ).start()

    def _do_refresh_app_states(self, device_serial: str):
        ok_installed, installed_output = run_adb(
            "shell", "pm", "list", "packages", serial=device_serial
        )
        if not ok_installed:
            self._ui_events.put(
                (self._show_app_refresh_error, (installed_output,))
            )
            return

        ok_disabled, disabled_output = run_adb(
            "shell", "pm", "list", "packages", "-d", serial=device_serial
        )
        if not ok_disabled:
            self._ui_events.put(
                (self._show_app_refresh_error, (disabled_output,))
            )
            return

        installed = parse_package_list(installed_output)
        disabled = parse_package_list(disabled_output)
        states = {
            package_id: {
                "installed": package_id in installed,
                "enabled": package_id in installed and package_id not in disabled,
                "suspended": False,
            }
            for package_id in self._app_packages
        }
        self._ui_events.put((self._update_app_state_labels, (states,)))

    def _show_app_refresh_error(self, error: str):
        if error != self._last_app_refresh_error:
            self._log(f"Could not refresh app states: {error}", color=WARNING)
            self._last_app_refresh_error = error
        for lbl in self._app_state_labels.values():
            lbl.config(text="Check failed", fg=WARNING)

    def _update_app_state_labels(self, states: dict):
        self._last_app_refresh_error = ""
        self._app_states = states
        for pkg, info in states.items():
            lbl = self._app_state_labels[pkg]
            enabled   = info.get("enabled", True)
            installed = info.get("installed", False)
            if not installed:
                lbl.config(text="Not installed", fg=SUBTEXT)
            elif not enabled:
                lbl.config(text="● Disabled", fg=WARNING)
            else:
                lbl.config(text="● Enabled", fg=UNLOCKED)
        self._update_selection_controls()

    # ── Lock ──────────────────────────────────────────────────────────────────

    def _lock_apps(self):
        if not self._device_connected:
            messagebox.showwarning("No Device", "Connect and authorize one Android device.")
            return
        if self._locked_apps:
            messagebox.showwarning(
                "Apps Already Restricted",
                "Authenticate and unlock the current app set before starting another lock.",
                parent=self,
            )
            return
        selected_apps = sorted(self._selected_apps)
        if not selected_apps:
            messagebox.showwarning(
                "No Apps Selected",
                "Select at least one installed app before locking.",
                parent=self,
            )
            return
        missing_apps = [
            package_id for package_id in selected_apps
            if self._app_states.get(package_id, {}).get("installed") is False
        ]
        if missing_apps:
            messagebox.showwarning(
                "App Not Installed",
                "Unselect packages not installed on this device or add the correct "
                "package ID:\n\n" + "\n".join(missing_apps),
                parent=self,
            )
            return
        if not messagebox.askyesno(
            "Confirm App Lock",
            "Attempt to disable, suspend, and restrict background activity for "
            f"{', '.join(self.app_labels[pkg] for pkg in selected_apps)} "
            "on the connected device?\n\n"
            "Android versions differ; check the activity log for partial failures. "
            "You can also manage apps with Android or ADB outside this dashboard.",
            parent=self,
        ):
            return

        self._locked_apps = selected_apps
        if not self._save_app_configuration():
            self._locked_apps = []
            self.config_data["locked_apps"] = []
            return

        self._lock_in_progress = True
        self._update_selection_controls()
        self._refresh_action_buttons()
        self._lock_btn.config(state="disabled", text="Locking…")
        self._log("Applying app restrictions…")
        threading.Thread(
            target=self._do_lock,
            args=(self._device_id, selected_apps),
            daemon=True,
        ).start()

    def _do_lock(self, device_serial: str, packages: list[str]):
        results = []
        for pkg in packages:
            pkg_results = []

            # Layer 1 — disable-user
            ok1, out1 = run_adb(
                "shell", "pm", "disable-user", "--user", "0", pkg,
                serial=device_serial,
            )
            pkg_results.append(("disable-user", ok1 or "disabled" in out1.lower(), out1))

            # Layer 2 — suspend
            ok2, out2 = run_adb(
                "shell", "pm", "suspend", "--user", "0", pkg,
                serial=device_serial,
            )
            pkg_results.append(("suspend", ok2 or "suspended" in out2.lower(), out2))

            # Layer 3 — deny background execution via appops
            ok3, out3 = run_adb("shell", "appops", "set", "--user", "0",
                                 pkg, "RUN_ANY_IN_BACKGROUND", "deny",
                                 serial=device_serial)
            pkg_results.append(("appops", ok3, out3))

            results.append((pkg, pkg_results))

        self._ui_events.put((self._finish_lock, (results,)))

    def _finish_lock(self, results):
        any_failed = False
        requested_apps = list(self._locked_apps)
        restricted_apps = []
        for pkg, pkg_results in results:
            label = self.app_labels.get(pkg, pkg)
            successes = [name for name, ok, _ in pkg_results if ok]
            failures  = [(name, out) for name, ok, out in pkg_results if not ok]
            if successes:
                restricted_apps.append(pkg)

            for name, out in failures:
                self._log(f"✗ {label} [{name}]: {out}", color=LOCKED)

            if len(successes) == len(pkg_results):
                self._log(f"✓ {label} restricted ({', '.join(successes)})")
                self._app_state_labels[pkg].config(text="Restricted", fg=LOCKED)
                self._app_states[pkg] = {"enabled": False, "suspended": True}
            else:
                any_failed = True
                state = "Partial" if successes else "Lock failed"
                color = WARNING if successes else LOCKED
                self._app_state_labels[pkg].config(text=state, fg=color)

        self._lock_in_progress = False
        self._locked_apps = restricted_apps
        if not self._save_app_configuration():
            self._locked_apps = requested_apps
            self.config_data["locked_apps"] = requested_apps
        self._update_selection_controls()
        self._refresh_action_buttons()
        self._lock_btn.config(text="🔒  Lock Distractions")

        if any_failed:
            messagebox.showwarning("Partial Lock", "Some layers failed. Check the activity log.")
        else:
            messagebox.showinfo(
                "Apps Restricted",
                "All requested restrictions succeeded. Enter your password to "
                "change the selection or restore the apps.",
                parent=self,
            )



    # ── Authentication ────────────────────────────────────────────────────────

    def _authenticate(self):
        pw = simpledialog.askstring(
            "Authentication",
            "Enter your dashboard password to unlock apps or edit the locked selection:",
            show="●",
            parent=self,
        )
        if pw is None:
            return
        if verify_password(pw, self.config_data):
            if self.config_data.get("password_algorithm") != PASSWORD_ALGORITHM:
                self.config_data.update(create_password_record(pw))
                save_config(self.config_data)
            self._unlock_authenticated = True
            self._auth_label.config(
                text="✅ Authenticated – you can unlock apps and change selections",
                fg=UNLOCKED,
            )
            self._update_selection_controls()
            self._refresh_action_buttons()
            self._log("Authentication successful.")
        else:
            messagebox.showerror("Wrong Password", "Incorrect password. Try again.")
            self._log("Authentication failed – wrong password.", color=LOCKED)

    # ── Unlock ────────────────────────────────────────────────────────────────

    def _unlock_apps(self):
        if not self._device_connected:
            messagebox.showwarning("No Device", "No Android device connected.")
            return
        if not self._unlock_authenticated:
            messagebox.showwarning("Not Authenticated", "Please authenticate first.")
            return
        packages = list(self._locked_apps)
        if not packages:
            packages = [
                package_id for package_id in sorted(self._selected_apps)
                if self._app_states.get(package_id, {}).get("installed") is not False
            ]
        if not packages:
            messagebox.showwarning(
                "No Apps Selected",
                "Select at least one app to restore.",
                parent=self,
            )
            return
        if not self._locked_apps:
            self._locked_apps = packages
            if not self._save_app_configuration():
                self._locked_apps = []
                self.config_data["locked_apps"] = []
                return

        self._unlock_in_progress = True
        self._update_selection_controls()
        self._refresh_action_buttons()
        self._unlock_btn.config(state="disabled", text="Unlocking…")
        self._log("Unlocking distraction apps…")
        threading.Thread(
            target=self._do_unlock,
            args=(self._device_id, packages),
            daemon=True,
        ).start()

    def _do_unlock(self, device_serial: str, packages: list[str]):
        results = []
        for pkg in packages:
            pkg_results = []

            # Reverse Layer 2 — unsuspend first so pm enable can work
            ok1, out1 = run_adb(
                "shell", "pm", "unsuspend", "--user", "0", pkg,
                serial=device_serial,
            )
            pkg_results.append(("unsuspend", ok1 or "unsuspended" in out1.lower(), out1))

            # Reverse Layer 1 — re-enable
            ok2, out2 = run_adb(
                "shell", "pm", "enable", "--user", "0", pkg,
                serial=device_serial,
            )
            pkg_results.append(("enable", ok2 or "enabled" in out2.lower(), out2))

            # Reverse Layer 3 — restore background appops
            ok3, out3 = run_adb("shell", "appops", "set", "--user", "0",
                                 pkg, "RUN_ANY_IN_BACKGROUND", "allow",
                                 serial=device_serial)
            pkg_results.append(("appops-restore", ok3, out3))

            results.append((pkg, pkg_results))

        self._ui_events.put((self._finish_unlock, (results,)))

    def _finish_unlock(self, results):
        any_failed = False
        for pkg, pkg_results in results:
            label = self.app_labels.get(pkg, pkg)
            successes = [name for name, ok, _ in pkg_results if ok]
            failures  = [(name, out) for name, ok, out in pkg_results if not ok]

            for name, out in failures:
                self._log(f"✗ {label} [{name}]: {out}", color=LOCKED)

            if len(successes) == len(pkg_results):
                self._log(f"✓ {label} fully unlocked ({', '.join(successes)})")
                self._app_state_labels[pkg].config(text="● Enabled", fg=UNLOCKED)
                self._app_states[pkg] = {"enabled": True, "suspended": False}
            else:
                any_failed = True
                state = "Partial" if successes else "Unlock failed"
                color = WARNING if successes else LOCKED
                self._app_state_labels[pkg].config(text=state, fg=color)

        self._unlock_in_progress = False
        if not any_failed:
            restored_apps = list(self._locked_apps)
            self._locked_apps = []
            if not self._save_app_configuration():
                self._locked_apps = restored_apps
                self.config_data["locked_apps"] = restored_apps

        # Reset auth after unlock
        self._reset_unlock_authentication()

        if any_failed:
            messagebox.showwarning("Partial Unlock", "Some operations failed. Check the activity log.")
        else:
            messagebox.showinfo("Apps Restored", "All requested restore operations succeeded.")

    def _reset_unlock_authentication(self):
        self._unlock_authenticated = False
        self._unlock_btn.config(text="🔓  Unlock Apps")
        self._auth_label.config(
            text="🔑 Authenticate to unlock apps or edit a locked selection",
            fg=SUBTEXT,
        )
        self._update_selection_controls()
        self._refresh_action_buttons()

    # ── Change password ───────────────────────────────────────────────────────

    def _change_password(self):
        # Verify old password first
        old_pw = simpledialog.askstring(
            "Change Password",
            "Enter your CURRENT password:",
            show="●", parent=self,
        )
        if old_pw is None:
            return
        if not verify_password(old_pw, self.config_data):
            messagebox.showerror("Wrong Password", "Current password is incorrect.")
            return

        dialog = PasswordSetupDialog(self)
        self.wait_window(dialog)
        if dialog.result:
            self.config_data.update(dialog.result)
            save_config(self.config_data)
            messagebox.showinfo("Password Changed", "Your password has been updated.")
            self._log("Password changed successfully.")


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app = ADBDashboard()
    app.mainloop()
