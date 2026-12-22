"""Live SSH connector — pull running configs from network devices."""

from __future__ import annotations

import logging
import os
import re
import socket
import tempfile
import uuid

from .ssh_shell import DeviceReadError, DeviceShell, ReadLimit

try:
    import paramiko  # type: ignore[import-untyped]

    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False

log = logging.getLogger(__name__)


def _require_paramiko():
    if not PARAMIKO_AVAILABLE:
        raise RuntimeError(
            "Live SSH connection requires the 'paramiko' library. "
            "Install it with: pip install paramiko"
        )


def known_hosts_file() -> str:
    """Pinned SSH host keys, kept beside the encryption key by default."""
    from .crypto import _key_file

    return os.environ.get("CASHEL_KNOWN_HOSTS") or os.path.join(
        os.path.dirname(os.path.abspath(_key_file())), "known_hosts"
    )


def _changed_key_message(hostname: str) -> str:
    return (
        f"The SSH host key for {hostname} has changed, so no password was sent. "
        "If the device was replaced or its keys were regenerated, remove the old "
        f"key with: ssh-keygen -f {known_hosts_file()} -R '{hostname}'"
    )


def _pin_policy():
    class PinOnFirstUse(paramiko.MissingHostKeyPolicy):
        """Save the key a host shows first; refuse any other key after that."""

        def missing_host_key(self, client, hostname, key):
            # Paramiko also gets here when a known host offers another key type.
            known = client.get_host_keys().lookup(hostname)
            if known or client._system_host_keys.lookup(hostname):
                raise paramiko.SSHException(_changed_key_message(hostname))
            path = known_hosts_file()
            os.makedirs(os.path.dirname(path), exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="ascii") as f:
                f.write(f"{hostname} {key.get_name()} {key.get_base64()}\n")
            log.warning(
                "Pinned new SSH host key for %s: %s %s",
                hostname,
                key.get_name(),
                key.get_fingerprint().hex(":"),
            )

    return PinOnFirstUse()


def _make_client(
    host,
    port,
    username,
    password,
    timeout,
    host_key_policy: str = "warn",
    pem_key_path: str | None = None,
    pem_passphrase: str | None = None,
):
    """Create and connect a Paramiko SSH client.

    *host_key_policy* controls how unknown host keys are handled:
      ``"strict"``   — RejectPolicy: refuse connections to hosts not in
                       known_hosts.  Most secure; requires the key in
                       ~/.ssh/known_hosts, the system file, or Cashel's own.
      ``"warn"``     — pin on first use (default): save the first key a host
                       shows, log it, and refuse the host if the key changes.
      ``"auto_add"`` — AutoAddPolicy: silently accept any host key.  Insecure
                       (MITM-vulnerable); available only for isolated lab use.

    *pem_key_path* — path to a PEM private key file (RSA, ECDSA, or Ed25519).
      When provided, key-based authentication is used instead of a password.
    *pem_passphrase* — optional passphrase for an encrypted PEM key.
    """
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    for path in (known_hosts_file(), os.path.expanduser("~/.ssh/known_hosts")):
        try:
            client.load_host_keys(path)
        except FileNotFoundError:
            pass
    if host_key_policy == "strict":
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
    elif host_key_policy == "auto_add":
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    else:
        client.set_missing_host_key_policy(_pin_policy())

    connect_kwargs: dict = {
        "hostname": host,
        "port": port,
        "username": username,
        "timeout": timeout,
        "look_for_keys": False,
        "allow_agent": False,
    }

    if pem_key_path:
        pp = pem_passphrase.encode() if pem_passphrase else None
        pkey = None
        for key_cls in (paramiko.RSAKey, paramiko.ECDSAKey, paramiko.Ed25519Key):
            try:
                pkey = key_cls.from_private_key_file(pem_key_path, password=pp)
                break
            except (paramiko.SSHException, ValueError):
                continue
        if pkey is None:
            raise ValueError(
                "Could not load PEM key. Ensure the file is a valid RSA, ECDSA, "
                "or Ed25519 private key and that the passphrase is correct."
            )
        connect_kwargs["pkey"] = pkey
    else:
        connect_kwargs["password"] = password

    try:
        client.connect(**connect_kwargs)
    except paramiko.BadHostKeyException as exc:
        client.close()
        raise paramiko.SSHException(_changed_key_message(exc.hostname)) from exc
    except Exception:
        client.close()
        raise
    return client


def _exec(client, command: str, timeout: int, max_seconds: float, failed: str) -> str:
    """Run one command to its end and return its output."""
    limit = ReadLimit(max_seconds)
    what = "reading the configuration"
    _, stdout, _ = client.exec_command(command, timeout=timeout)
    channel = stdout.channel
    chunks = []
    try:
        while chunk := channel.recv(65536):
            limit.check(what, len(chunk))
            chunks.append(chunk)
    except socket.timeout as exc:
        raise DeviceReadError(
            f"The host stopped answering while {what}, so nothing was audited."
        ) from exc
    if not channel.status_event.wait(timeout):
        raise DeviceReadError("The host did not say whether the command worked.")
    out = b"".join(chunks).decode("utf-8", errors="ignore")
    if channel.recv_exit_status() != 0 or not out.strip():
        raise RuntimeError(failed)
    return out


# ── Network devices (interactive shell) ───────────────────────────────────────


def _reject_errors(output: str, command: str) -> str:
    """Raise when the device answered a command with an error."""
    head = output.strip()[:300]
    if re.match(
        r"(?:%|ERROR:|Command fail|Unknown action|Unknown command|Invalid syntax"
        r"|Syntax error|error:|\^)",
        head,
        re.IGNORECASE,
    ):
        raise DeviceReadError(
            f"The device rejected '{command}': {head.splitlines()[0]} "
            "Check that the account may read the full configuration."
        )
    return output


def _pull_asa(shell: DeviceShell, password: str, enable_password: str) -> str:
    # The FTD shell shows a bare ">" and has no enable mode or pager command.
    if shell.prompt != ">":
        if shell.prompt.endswith(">"):
            shell.enable(enable_password or password)
        shell.run("terminal pager 0")
    command = "show running-config"
    return _reject_errors(shell.run(command), command)


def _pull_fortinet(shell: DeviceShell, *_) -> str:
    # The pager setting is stored on the device, so page through instead.
    config = _reject_errors(shell.run("show"), "show")
    if "#config-version=" not in config:
        version = re.search(r"^Version:.*", shell.run("get system status"), re.M)
        if version:
            config = f"#{version.group(0).strip()}\n{config}"
    return config


def _pull_paloalto(shell: DeviceShell, *_) -> str:
    shell.run("set cli pager off")
    shell.run("set cli config-output-format xml")
    version = re.search(r"^sw-version:\s*(\S+)", shell.run("show system info"), re.M)
    output = shell.run("show config running")
    start, end = output.find("<config"), output.rfind("</config>")
    if start < 0 or end < 0:
        raise DeviceReadError(
            "The device did not return its configuration as XML. "
            "Check that the account may run 'show config running'."
        )
    config = output[start : end + len("</config>")] + "\n"
    if version:
        config += f"<!-- sw-version: {version.group(1)} -->\n"
    return config


def _pull_juniper(shell: DeviceShell, *_) -> str:
    if shell.prompt.endswith("%"):  # root logs in to the Unix shell
        shell.change_mode("cli")
    shell.run("set cli screen-length 0")
    shell.run("set cli screen-width 0")
    command = "show configuration | display set"
    output = _reject_errors(shell.run(command), command)
    # Clustered devices print the node role on the line above the prompt.
    return re.sub(r"\n*\{[a-z]+(?::node\d+)?\}\s*\Z", "\n", output)


# ── Hosts (single command) ────────────────────────────────────────────────────


def _pull_pfsense(client, timeout: int, max_seconds: float) -> str:
    """Needs an SSH user with shell access, not only the menu."""
    out = _exec(
        client,
        "cat /conf/config.xml",
        timeout,
        max_seconds,
        "Could not read /conf/config.xml. The SSH user needs shell access.",
    )
    if "</pfsense>" not in out and "</opnsense>" not in out:
        raise DeviceReadError("The pfSense config was cut off and was not audited.")
    return out


def _pull_iptables(client, timeout: int, max_seconds: float) -> str:
    """Needs root, or sudo without a password."""
    return _exec(
        client,
        "iptables-save 2>/dev/null || sudo -n iptables-save 2>/dev/null",
        timeout,
        max_seconds,
        "iptables-save failed. Check permissions and that iptables is installed.",
    )


def _pull_nftables(client, timeout: int, max_seconds: float) -> str:
    """Needs root, or sudo without a password."""
    return _exec(
        client,
        "nft list ruleset 2>/dev/null || sudo -n nft list ruleset 2>/dev/null",
        timeout,
        max_seconds,
        "nft list ruleset failed. Check permissions and that nftables is installed.",
    )


# ── Main entrypoint ───────────────────────────────────────────────────────────

_SUFFIXES = {
    "asa": ".txt",
    "ftd": ".txt",
    "fortinet": ".txt",
    "iptables": ".txt",
    "juniper": ".txt",
    "nftables": ".txt",
    "paloalto": ".xml",
    "pfsense": ".xml",
}
_SHELL_PULLERS = {
    "asa": _pull_asa,
    "ftd": _pull_asa,
    "fortinet": _pull_fortinet,
    "juniper": _pull_juniper,
    "paloalto": _pull_paloalto,
}
_EXEC_PULLERS = {
    "iptables": _pull_iptables,
    "nftables": _pull_nftables,
    "pfsense": _pull_pfsense,
}
SUPPORTED_VENDORS = frozenset(_SUFFIXES)


def connect_and_pull(
    vendor,
    host,
    port,
    username,
    password,
    timeout=30,
    upload_folder=None,
    host_key_policy: str = "warn",
    pem_key_path: str | None = None,
    pem_passphrase: str | None = None,
    enable_password: str = "",
    max_seconds: int = 90,
):
    """
    Connect to a live device, pull its running config, and save to a temp file.

    Returns (temp_file_path, raw_content_str).
    Raises RuntimeError / paramiko exceptions on failure.

    *pem_key_path* — path to a PEM private key file for key-based auth.
    *pem_passphrase* — optional passphrase for the PEM key.
    *enable_password* — Cisco only; the login password is used when empty.
    *max_seconds* — longest the whole read may take.
    """
    if vendor not in SUPPORTED_VENDORS:
        raise ValueError(f"Live SSH not supported for vendor: {vendor}")

    _require_paramiko()
    client = _make_client(
        host,
        int(port),
        username,
        password,
        int(timeout),
        host_key_policy,
        pem_key_path,
        pem_passphrase,
    )
    try:
        if vendor in _SHELL_PULLERS:
            channel = client.invoke_shell(width=511, height=1000)
            shell = DeviceShell(channel, int(timeout), max_seconds)
            content = _SHELL_PULLERS[vendor](shell, password, enable_password)
        else:
            content = _EXEC_PULLERS[vendor](client, int(timeout), max_seconds)
    finally:
        client.close()

    if not content or len(content.strip()) < 50:
        raise RuntimeError(
            "Device returned an empty or very short response. "
            "Check credentials and that the account has sufficient privileges."
        )

    suffix = _SUFFIXES[vendor]
    folder = upload_folder or tempfile.gettempdir()
    tmp_path = os.path.join(folder, f"cashel_live_{uuid.uuid4().hex}{suffix}")
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(content)

    return tmp_path, content
