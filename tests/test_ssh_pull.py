"""Live pulls against a real local SSH server that plays each device."""

from __future__ import annotations

import socket
import threading
import time

import paramiko
import pytest

from cashel import ssh_connector, ssh_shell
from cashel.ssh_connector import connect_and_pull
from cashel.ssh_shell import DeviceReadError

HOST_KEY = paramiko.ECDSAKey.generate()
ACL = "\r\n".join(f"access-list OUT permit tcp any host 10.0.0.{i}" for i in range(9))


class _Server(paramiko.ServerInterface):
    def __init__(self, device):
        self.device = device
        self.shell = threading.Event()

    def check_auth_password(self, username, password):
        self.device.passwords.append(password)
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *_):
        return True

    def check_channel_shell_request(self, channel):
        self.shell.set()
        return True

    def check_channel_exec_request(self, channel, command):
        def answer():
            time.sleep(0.1)  # let the server confirm the request first
            out, status = self.device.commands[command.decode()]
            channel.sendall(out)
            channel.send_exit_status(status)
            channel.close()

        threading.Thread(target=answer, daemon=True).start()
        return True


class Device:
    """Scripted device. ``commands`` maps input lines to output.

    A value may be a string, or a callable that drives the channel itself.
    """

    def __init__(self, prompt, commands, greeting="", key=HOST_KEY):
        self.prompt, self.commands, self.greeting = prompt, commands, greeting
        self.key = key
        self.passwords: list[str] = []
        self.received: list[str] = []
        self.sessions: list[paramiko.Transport] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._talk, args=(conn,), daemon=True).start()

    def _talk(self, conn):
        transport = paramiko.Transport(conn)
        self.sessions.append(transport)  # kept, or the session closes with it
        transport.add_server_key(self.key)
        server = _Server(self)
        try:
            transport.start_server(server=server)
        except (paramiko.SSHException, EOFError):
            return  # the client refused our host key
        channel = transport.accept(5)
        if channel and server.shell.wait(1):
            try:
                self._session(channel)
            except OSError:
                pass

    def readline(self, channel):
        line = b""
        while not line.endswith(b"\n"):
            data = channel.recv(1)
            if not data:
                raise OSError
            line += data
        self.received.append(line.decode().strip())
        return self.received[-1]

    def _session(self, channel):
        channel.sendall(self.greeting + self.prompt)
        while True:
            line = self.readline(channel)
            channel.sendall(line + "\r\n")
            reply = self.commands.get(line, "")
            if callable(reply):
                reply(self, channel)
            else:
                channel.sendall(reply)
            channel.sendall("\r\n" + self.prompt)


@pytest.fixture(autouse=True)
def _own_known_hosts(tmp_path, monkeypatch):
    monkeypatch.setenv("CASHEL_KNOWN_HOSTS", str(tmp_path / "known_hosts"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(ssh_shell, "_QUIET", 0.2)


def pull(device, vendor, tmp_path, **kwargs):
    kwargs.setdefault("timeout", 5)
    _, text = connect_and_pull(
        vendor,
        "127.0.0.1",
        device.port,
        "u",
        "login-pw",
        upload_folder=tmp_path,
        **kwargs,
    )
    return text


def _enable(expected):
    def reply(device, channel):
        channel.sendall("Password: ")
        given = device.readline(channel)
        if given == expected:
            device.prompt = "fw/pri/act# "
        else:
            channel.sendall("\r\nInvalid password")

    return reply


def test_asa_enters_enable_mode(tmp_path):
    device = Device(
        "fw/pri/act> ",
        {
            "enable": _enable("secret"),
            "show running-config": f": Saved\r\n{ACL}\r\n: end",
        },
        greeting="Type help or '?' for a list of available commands.\r\n",
    )
    text = pull(device, "asa", tmp_path, enable_password="secret")
    assert text.startswith(": Saved\naccess-list OUT")
    assert text.rstrip().endswith(": end")
    assert "fw/pri/act" not in text


def test_asa_enable_reuses_the_login_password(tmp_path):
    device = Device("fw> ", {"enable": _enable("login-pw"), "show running-config": ACL})
    assert "access-list" in pull(device, "asa", tmp_path)


def test_asa_wrong_enable_password_is_explained(tmp_path):
    device = Device("fw> ", {"enable": _enable("secret")})
    with pytest.raises(DeviceReadError, match="enable password"):
        pull(device, "asa", tmp_path)
    assert "show running-config" not in device.received


def test_ftd_shell_needs_no_enable(tmp_path):
    device = Device("> ", {"show running-config": f"NGFW Version 7.4.1\r\n{ACL}"})
    assert "10.0.0.8" in pull(device, "asa", tmp_path)
    assert device.received == ["show running-config"]


def test_a_long_pause_does_not_cut_the_config_short(tmp_path):
    def slow(_, channel):
        channel.sendall(ACL[:100])
        time.sleep(2.5)  # the old reader gave up after about two seconds
        channel.sendall(ACL[100:])

    device = Device("fw# ", {"show running-config": slow})
    assert "10.0.0.8" in pull(device, "asa", tmp_path)


def test_a_read_that_never_finishes_is_an_error(tmp_path):
    def stuck(_, channel):
        channel.sendall(ACL)
        time.sleep(4)

    device = Device("fw# ", {"show running-config": stuck})
    with pytest.raises(DeviceReadError, match="incomplete"):
        pull(device, "asa", tmp_path, timeout=2)
    assert list(tmp_path.glob("cashel_live_*")) == []


def _flood(_, channel):
    """Send output without a break, and never a prompt."""
    while True:
        channel.sendall(ACL + "\r\n")


def test_output_that_never_stops_ends_at_the_deadline(tmp_path):
    device = Device("fw# ", {"show running-config": _flood})
    started = time.monotonic()
    with pytest.raises(DeviceReadError, match="after 2 seconds"):
        pull(device, "asa", tmp_path, max_seconds=2)
    assert time.monotonic() - started < 4
    assert list(tmp_path.glob("cashel_live_*")) == []


def test_output_has_a_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(ssh_shell, "MAX_BYTES", 1024 * 1024)
    device = Device("fw# ", {"show running-config": _flood})
    with pytest.raises(DeviceReadError, match="more than 1 MB"):
        pull(device, "asa", tmp_path)


class _Endless:
    """A channel that has more output every time it is asked."""

    closed = False
    channel = property(lambda self: self)

    def exec_command(self, *_, **__):
        return None, self, None

    def recv_ready(self):
        return True

    def recv(self, _size):
        time.sleep(0.01)
        return b"access-list OUT permit tcp any any\r\n" * 100


def test_the_deadline_holds_when_data_is_always_waiting():
    with pytest.raises(DeviceReadError, match="after 0.2 seconds"):
        ssh_shell.DeviceShell(_Endless(), 5, 0.2)


def test_host_commands_have_the_same_limits(monkeypatch):
    args = (_Endless(), "iptables-save", 5)
    with pytest.raises(DeviceReadError, match="after 0.2 seconds"):
        ssh_connector._exec(*args, 0.2, "failed")
    monkeypatch.setattr(ssh_shell, "MAX_BYTES", 10_000)
    with pytest.raises(DeviceReadError, match="more than"):
        ssh_connector._exec(*args, 60, "failed")


def test_many_pages_are_read_once_each(tmp_path, monkeypatch):
    """The work must grow with the config, not with pages times config."""
    pages = 300
    lines = [f"    edit {n}\r\n" + "x" * 400 for n in range(pages)]

    def paged(_, channel):
        for line in lines:
            channel.sendall(line + "\r\n--More-- ")
            assert channel.recv(1) == b" "
            channel.sendall("\r         \r")
        channel.sendall("end")

    handled = []

    class Counter:
        def sub(self, new, text):
            handled.append(len(text))
            return ansi.sub(new, text)

    ansi = ssh_shell._ANSI_RE
    monkeypatch.setattr(ssh_shell, "_ANSI_RE", Counter())
    device = Device("FGT-1 # ", {"show": paged})
    text = pull(device, "fortinet", tmp_path, timeout=20)
    assert text.count("    edit ") == pages and "More" not in text
    assert sum(handled) < 20 * sum(map(len, lines))


def test_a_dropped_session_is_an_error(tmp_path):
    def drop(_, channel):
        channel.sendall(ACL)
        channel.close()

    device = Device("fw# ", {"show running-config": drop})
    with pytest.raises(DeviceReadError, match="closed the session"):
        pull(device, "asa", tmp_path)


def test_command_errors_are_not_audited(tmp_path):
    reply = "ERROR: % Invalid input detected at '^' marker.\r\n" + "x" * 60
    device = Device("fw# ", {"show running-config": reply})
    with pytest.raises(DeviceReadError, match="rejected"):
        pull(device, "asa", tmp_path)


def test_fortinet_pages_through_the_full_config(tmp_path):
    def paged(_, channel):
        channel.sendall('config firewall address\r\n    edit "a"\r\n--More-- ')
        assert channel.recv(1) == b" "
        channel.sendall("\r         \r    next\r\nend\r\nconfig firewall policy\r\nend")

    device = Device(
        "FGT-1 # ",
        {
            "show": paged,
            "get system status": "Version: FortiGate-60F v7.4.2,build2571 (GA.F)",
        },
    )
    text = pull(device, "fortinet", tmp_path)
    assert text.startswith("#Version: FortiGate-60F v7.4.2")
    assert '    edit "a"\n    next\nend\nconfig firewall policy\nend' in text
    assert "More" not in text
    # The pager is a saved setting, so the pull must not touch it.
    assert device.received == ["show", "get system status"]


def test_paloalto_asks_for_xml(tmp_path):
    xml = '<config version="11.1.0"><devices/></config>' + " " * 40
    device = Device(
        "admin@PA-1(active)> ",
        {
            "show system info": "hostname: PA-1\r\nsw-version: 11.1.2-h3\r\n",
            "show config running": f"<response><result>{xml}</result></response>",
        },
    )
    text = pull(device, "paloalto", tmp_path)
    assert text.startswith('<config version="11.1.0">')
    assert "<!-- sw-version: 11.1.2-h3 -->" in text
    assert "set cli config-output-format xml" in device.received


def test_paloalto_brace_format_is_refused(tmp_path):
    device = Device("admin@PA-1> ", {"show config running": "config { devices { } }"})
    with pytest.raises(DeviceReadError, match="XML"):
        pull(device, "paloalto", tmp_path)


def test_juniper_root_login_starts_the_cli(tmp_path):
    def cli(device, _):
        device.prompt = "{primary:node0}\r\nroot@srx> "

    lines = "\r\n".join(f"set system host-name srx{i}" for i in range(5))
    device = Device(
        "root@srx% ", {"cli": cli, "show configuration | display set": lines}
    )
    text = pull(device, "juniper", tmp_path)
    assert text.startswith("set system host-name srx0")
    assert text.rstrip().endswith("srx4")


def test_failed_host_command_is_an_error(tmp_path):
    command = "iptables-save 2>/dev/null || sudo -n iptables-save 2>/dev/null"
    device = Device("", {command: ("*filter\n" * 20, 1)})
    with pytest.raises(RuntimeError, match="iptables-save failed"):
        pull(device, "iptables", tmp_path)


# ── Host keys ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("new_key", [paramiko.ECDSAKey, paramiko.RSAKey])
def test_changed_host_key_is_refused_before_the_password(tmp_path, new_key):
    device = Device("fw# ", {"show running-config": ACL})
    pull(device, "asa", tmp_path)
    pull(device, "asa", tmp_path)  # the pinned key is accepted again
    pinned = (tmp_path / "known_hosts").read_text()
    assert len(pinned.splitlines()) == 1
    assert (tmp_path / "known_hosts").stat().st_mode & 0o777 == 0o600

    device.passwords.clear()
    device.key = (
        new_key.generate(2048) if new_key is paramiko.RSAKey else new_key.generate()
    )
    with pytest.raises(paramiko.SSHException, match="has changed"):
        pull(device, "asa", tmp_path)
    assert device.passwords == []
    assert (tmp_path / "known_hosts").read_text() == pinned


def test_strict_refuses_unknown_and_accepts_pinned(tmp_path):
    device = Device("fw# ", {"show running-config": ACL})
    with pytest.raises(paramiko.SSHException):
        pull(device, "asa", tmp_path, host_key_policy="strict")
    assert device.passwords == []
    pull(device, "asa", tmp_path)
    pull(device, "asa", tmp_path, host_key_policy="strict")


def test_saved_auto_add_setting_now_pins(tmp_path, monkeypatch):
    from cashel import settings

    path = tmp_path / "settings.json"
    path.write_text('{"ssh_host_key_policy": "auto_add", "auth_enabled": false}')
    monkeypatch.setattr(settings, "SETTINGS_FILE", str(path))
    assert settings.get_settings()["ssh_host_key_policy"] == "warn"

    device = Device("fw# ", {"show running-config": ACL})
    pull(device, "asa", tmp_path, host_key_policy="auto_add")
    device.passwords.clear()
    device.key = paramiko.ECDSAKey.generate()
    with pytest.raises(paramiko.SSHException, match="has changed"):
        pull(device, "asa", tmp_path, host_key_policy="auto_add")
    assert device.passwords == []


def test_every_vendor_in_the_schedule_form_is_supported():
    from cashel.schedule_store import VALID_VENDORS

    assert set(VALID_VENDORS) - {"cisco"} == ssh_connector.SUPPORTED_VENDORS
