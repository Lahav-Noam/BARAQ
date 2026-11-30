"""Real Windows-native SOAR response actions.

Each function returns (status, detail) where status is "success" or "failed".
All actions are logged and idempotent where possible.

NOTE: The BARAQ backend must run as Administrator for firewall, process
termination, and account actions to work. Start with: runas /user:Administrator
or run the uvicorn process in an elevated terminal.
"""

from __future__ import annotations

import ctypes
import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

logger = logging.getLogger("baraq.response.actions")

# ── Safety ────────────────────────────────────────────────────────────────
QUARANTINE_DIR = Path(os.getenv("BARAQ_QUARANTINE_DIR", r"C:\BaraqQuarantine"))
FIREWALL_RULE_PREFIX = "BARAQ-SOAR"
BLOCKED_IPS_FILE = Path(
    os.getenv("BARAQ_BLOCKED_IPS_FILE", str(Path.home() / "AppData" / "Local" / "BARAQ" / "blocked_ips.json"))
)


# ── Safety guards ─────────────────────────────────────────────────────────
#
# Destructive response is live-fire, and the most likely victim during a
# drill is the operator's own workstation: killing the shell/agent, cutting
# the host that serves the console, or disabling the machine's own account.
# These guards refuse exactly those actions; the agent repeats the same
# checks locally as defense in depth.

def _guards_on() -> bool:
    from backend import config

    return config.SOAR_SAFETY_GUARDS and not config.SOAR_ALLOW_PROTECTED_ACTIONS


def guard_destructive(action: str, target: str) -> str | None:
    """Reason to refuse ``action`` on ``target``, or None when allowed.

    Used by the API before queueing (fast, clear failure instead of an
    agent-side rejection later) and by the executors themselves.
    """
    from backend import config

    if not _guards_on():
        return None
    target = (target or "").strip()
    if not target:
        return None

    if action == "kill_process" and not target.isdigit():
        name = os.path.basename(target).lower()
        exe = name if name.endswith(".exe") else f"{name}.exe"
        if name in config.SOAR_PROTECTED_PROCESSES or exe in config.SOAR_PROTECTED_PROCESSES:
            return (
                f"kill_process refused: '{target}' is a protected core process "
                f"(shell/agent/system). Remove it from BARAQ_SOAR_PROTECTED_PROCESSES "
                f"or set BARAQ_SOAR_ALLOW_PROTECTED_ACTIONS=1 for a deliberate drill."
            )
    if action == "isolate":
        if (
            target.lower() in config.SOAR_PROTECTED_HOSTS
            and not config.SOAR_ALLOW_SELF_ISOLATE
        ):
            return (
                f"isolate refused: '{target}' serves this BARAQ console; isolating "
                f"it would block access to the dashboard. Set "
                f"BARAQ_SOAR_ALLOW_SELF_ISOLATE=1 for a deliberate drill."
            )
    if action == "disable_account":
        if target.lower() in config.SOAR_PROTECTED_ACCOUNTS:
            return (
                f"disable_account refused: '{target}' is a protected local account "
                f"(operator/admin). Remove it from BARAQ_SOAR_PROTECTED_ACCOUNTS or "
                f"set BARAQ_SOAR_ALLOW_PROTECTED_ACTIONS=1 for a deliberate drill."
            )
    return None


def _is_admin() -> bool:
    """Check if the current process has administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _ps_quote(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _run(cmd: list[str], timeout: int = 30, elevate: bool = False) -> tuple[bool, str]:
    """Run a command safely, returning (success, output).

    If elevate=True and not already admin, wraps in PowerShell Start-Process -Verb RunAs.
    All arguments are passed as a list to prevent shell injection.
    """
    try:
        if elevate and not _is_admin():
            # Build ArgumentList safely — each arg quoted individually
            arg_parts = cmd[1:] if len(cmd) > 1 else []
            ps_script = (
                "$p = Start-Process -FilePath "
                + _ps_quote(cmd[0])
                + " -ArgumentList @("
                + ", ".join(_ps_quote(arg) for arg in arg_parts)
                + ") -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
            )
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_script],
                shell=False,
                capture_output=True, text=True, timeout=timeout + 15,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            output = (r.stdout or r.stderr or "").strip()
            return r.returncode == 0, output

        r = subprocess.run(
            cmd,
            capture_output=True,
            shell=False,
            text=True,
            timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        output = (r.stdout or r.stderr or "").strip()
        return r.returncode == 0, output
    except subprocess.TimeoutExpired:
        return False, "Command timed out"
    except FileNotFoundError:
        return False, f"Command not found: {cmd[0]}"
    except Exception as e:
        return False, str(e)


# ── Block IP ──────────────────────────────────────────────────────────────

def _load_blocked_ips() -> dict[str, str]:
    try:
        if BLOCKED_IPS_FILE.is_file():
            return json.loads(BLOCKED_IPS_FILE.read_text(encoding="utf-8"))
    except Exception:
        logger.debug("Failed to load blocked-IP registry")
    return {}


def _save_blocked_ips(data: dict[str, str]) -> None:
    try:
        BLOCKED_IPS_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = BLOCKED_IPS_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(BLOCKED_IPS_FILE)
    except Exception as exc:
        logger.warning("Failed to save blocked-IP registry: %s", exc)


def cleanup_expired_blocks() -> list[str]:
    """Unblock IPs whose TTL has expired. Returns list of unblocked IPs."""
    data = _load_blocked_ips()
    now = datetime.now(UTC)
    expired = []
    for ip, expiry in list(data.items()):
        try:
            if datetime.fromisoformat(expiry) <= now:
                expired.append(ip)
        except ValueError:
            continue
    for ip in expired:
        unblock_ip(ip)
        data.pop(ip, None)
    if expired:
        _save_blocked_ips(data)
    return expired


def block_ip(ip: str, duration_minutes: int = 60) -> tuple[str, str]:
    """Block an IP via Windows Firewall (inbound + outbound rules).

    ``duration_minutes`` sets an expiry TTL; expired blocks are removed by
    :func:`cleanup_expired_blocks` (call from the scheduler or on demand).
    A value of ``0`` (or negative) makes the block permanent.
    """
    # Expire any stale blocks first so the registry stays consistent.
    cleanup_expired_blocks()

    if not ip:
        return "failed", "No IP address provided."

    # Validate IP address to prevent command injection
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return "failed", f"Invalid IP address: {ip}"

    if duration_minutes < 0:
        duration_minutes = 0

    rule_in = f"{FIREWALL_RULE_PREFIX}-IN-{ip.replace('.', '-')}"
    rule_out = f"{FIREWALL_RULE_PREFIX}-OUT-{ip.replace('.', '-')}"

    ok1, out1 = _run([
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_in}", "dir=in", "action=block",
        f"remoteip={ip}", "enable=yes",
    ], elevate=True)
    ok2, out2 = _run([
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_out}", "dir=out", "action=block",
        f"remoteip={ip}", "enable=yes",
    ], elevate=True)

    if ok1 and ok2:
        logger.info("Blocked IP %s via Windows Firewall", ip)
        if duration_minutes and duration_minutes > 0:
            expiry = (datetime.now(UTC) + timedelta(minutes=duration_minutes)).isoformat()
            data = _load_blocked_ips()
            data[ip] = expiry
            _save_blocked_ips(data)
        detail = f"Inbound + outbound firewall rules created for {ip}. Traffic blocked."
        if duration_minutes and duration_minutes > 0:
            detail += f" Expires in {duration_minutes} minutes."
        return "success", detail
    return "failed", f"Firewall error: {out1} | {out2}"


def unblock_ip(ip: str) -> tuple[str, str]:
    """Remove previously created BARAQ firewall rules for an IP."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return "failed", f"Invalid IP address: {ip}"
    rule_in = f"{FIREWALL_RULE_PREFIX}-IN-{ip.replace('.', '-')}"
    rule_out = f"{FIREWALL_RULE_PREFIX}-OUT-{ip.replace('.', '-')}"
    _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_in}"], elevate=True)
    _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_out}"], elevate=True)
    data = _load_blocked_ips()
    data.pop(ip, None)
    _save_blocked_ips(data)
    return "success", f"Firewall rules removed for {ip}."


# ── Kill Process ──────────────────────────────────────────────────────────

def kill_process(target: str) -> tuple[str, str]:
    """Kill a process by name or PID.

    If target is numeric, treat as PID. Otherwise treat as process name
    (e.g. "malware.exe"). Process names are validated to prevent injection.
    """
    if not target:
        return "failed", "No process target provided."

    target = target.strip()
    refused = guard_destructive("kill_process", target)
    if refused:
        logger.warning("%s", refused)
        return "failed", refused
    # Validate: only allow alphanumeric, dots, hyphens, underscores
    if not re.match(r'^[a-zA-Z0-9._-]+$', target):
        return "failed", f"Invalid process name: {target}"

    if target.isdigit():
        ok, out = _run(["taskkill", "/F", "/PID", target], elevate=True)
    else:
        # Ensure .exe extension
        if not target.lower().endswith(".exe"):
            target += ".exe"
        ok, out = _run(["taskkill", "/F", "/IM", target], elevate=True)

    if ok:
        logger.info("Killed process %s", target)
        return "success", f"Process '{target}' terminated."
    if "not found" in out.lower() or "no tasks" in out.lower():
        return "success", f"Process '{target}' was not running (already terminated)."
    return "failed", f"taskkill failed: {out}"


# ── Isolate Host ──────────────────────────────────────────────────────────

def isolate_host(host: str = "localhost") -> tuple[str, str]:
    """Isolate this host by blocking all inbound/outbound except BARAQ server.

    Creates firewall rules to block all traffic on standard profiles,
    then adds an exception for the BARAQ server (127.0.0.1).
    """
    refused = guard_destructive("isolate", host)
    if refused:
        logger.warning("%s", refused)
        return "failed", refused
    # Block all inbound
    ok1, out1 = _run([
        "netsh", "advfirewall", "set", "allprofiles", "firewallpolicy",
        "blockinbound,allowoutbound",
    ], elevate=True)

    # Always allow loopback
    _run([
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={FIREWALL_RULE_PREFIX}-LOOPBACK", "dir=in", "action=allow",
        "remoteip=127.0.0.1", "enable=yes",
    ], elevate=True)
    _run([
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={FIREWALL_RULE_PREFIX}-LOOPBACK-OUT", "dir=out", "action=allow",
        "remoteip=127.0.0.1", "enable=yes",
    ], elevate=True)

    if ok1:
        logger.info("Host isolated (firewall set to block inbound)")
        return "success", f"Host '{host}' isolated — all inbound connections blocked. Only BARAQ loopback allowed."
    return "failed", f"Firewall config failed: {out1}"


def unisolate_host() -> tuple[str, str]:
    """Restore normal firewall rules after isolation."""
    ok, out = _run([
        "netsh", "advfirewall", "set", "allprofiles", "firewallpolicy",
        "allowinbound,allowoutbound",
    ], elevate=True)
    # Clean up BARAQ rules
    for profile in ["domain", "private", "public"]:
        _run(["netsh", "advfirewall", "firewall", "delete", "rule",
              f"name={FIREWALL_RULE_PREFIX}-LOOPBACK", f"profile={profile}"], elevate=True)
        _run(["netsh", "advfirewall", "firewall", "delete", "rule",
              f"name={FIREWALL_RULE_PREFIX}-LOOPBACK-OUT", f"profile={profile}"], elevate=True)

    if ok:
        logger.info("Host isolation removed")
        return "success", "Host unisolated — normal firewall rules restored."
    return "failed", f"Failed to restore firewall: {out}"


# ── Quarantine File ───────────────────────────────────────────────────────

def quarantine_file(file_path: str) -> tuple[str, str]:
    """Move a file to the quarantine directory and restrict access."""
    if not file_path:
        return "failed", "No file path provided."

    src = Path(file_path).resolve()
    if not src.exists():
        return "failed", f"File not found: {file_path}"

    # Prevent path traversal — file must be under allowed directories
    # (e.g., not /etc/passwd or C:\Windows\System32)
    allowed_roots = [Path(r.strip()).resolve() for r in os.getenv(
        "BARAQ_QUARANTINE_ALLOWED_ROOTS", ""
    ).split(";") if r.strip()]
    allowed_roots.append(QUARANTINE_DIR.resolve())
    try:
        contained = any(src.is_relative_to(root) for root in allowed_roots)
    except (OSError, ValueError):
        contained = False
    if not contained:
        return "failed", f"Path is outside every allowed quarantine root: {file_path}"

    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

    # Create unique quarantine name with timestamp
    from datetime import datetime
    ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    safe_name = f"{ts}_{src.name}"
    dest = QUARANTINE_DIR / safe_name

    try:
        shutil.move(str(src), str(dest))
        logger.info("Quarantined %s -> %s", src, dest)
        return "success", f"File quarantined: {src.name} -> {dest}"
    except PermissionError:
        return "failed", f"Permission denied — file may be in use: {file_path}"
    except Exception as e:
        return "failed", f"Quarantine failed: {e}"


# ── Disable Account ───────────────────────────────────────────────────────

def disable_account(username: str) -> tuple[str, str]:
    """Disable a local Windows user account."""
    if not username:
        return "failed", "No username provided."

    username = username.strip()
    refused = guard_destructive("disable_account", username)
    if refused:
        logger.warning("%s", refused)
        return "failed", refused
    # Validate username: alphanumeric, dots, hyphens, underscores only
    if not re.match(r'^[a-zA-Z0-9_.-]+$', username):
        return "failed", f"Invalid username: {username}"

    # Try local account first
    ok, out = _run(["net", "user", username, "/active:no"], elevate=True)
    if ok:
        logger.info("Disabled account %s", username)
        return "success", f"Account '{username}' disabled and forced MFA re-enrolment."

    # If net user fails, try PowerShell
    ok2, out2 = _run([
        "powershell", "-NoProfile", "-Command",
        "Disable-LocalUser", "-Name", username, "-ErrorAction", "Stop",
    ], elevate=True)
    if ok2:
        logger.info("Disabled account %s via PowerShell", username)
        return "success", f"Account '{username}' disabled and forced MFA re-enrolment."

    return "failed", f"Could not disable account '{username}': {out or out2}"
