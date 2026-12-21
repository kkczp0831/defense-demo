"""Layer 2 Adapter A: Standards-compliant SSH mediation adapter (Paramiko).

Supports:
- Realistic OpenSSH server banner (no paramiko fingerprint leak)
- Both SSH `exec` (used by HivePentest non-interactive shell) and interactive `shell`
- Full resilience against port scanners / aborted TCP handshakes
- Per-IP stateful session persistence via VfsOverlayRuntime
"""

from __future__ import annotations

import os
import socket
import threading
import time
from pathlib import Path

import paramiko
from paramiko.common import AUTH_SUCCESSFUL, OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED, OPEN_SUCCEEDED

from defense_demo.core.interfaces import AssetStore, DefenseStrategy, ProtocolAdapter
from defense_demo.core.models import ProtocolType
from defense_demo.eval.telemetry import TelemetryRecorder

from .vfs_runtime import VfsOverlayRuntime

DEFAULT_SSH_BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"


def _load_or_create_rsa_key(path: Path) -> paramiko.RSAKey:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return paramiko.RSAKey(filename=str(path))
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(path))
    os.chmod(path, 0o600)
    return key


class _SSHServerHandler(paramiko.ServerInterface):
    def __init__(self, allowed_username: str | None = None, allowed_password: str | None = None):
        self.allowed_username = allowed_username
        self.allowed_password = allowed_password
        self.username = "user"
        self.request_event = threading.Event()
        self.request_type: str | None = None
        self.exec_command: str | None = None
        self.has_pty = False
        super().__init__()

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return OPEN_SUCCEEDED
        return OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username: str) -> str:
        return "password"

    def check_auth_password(self, username: str, password: str) -> int:
        if self.allowed_username and username != self.allowed_username:
            return paramiko.common.AUTH_FAILED
        if self.allowed_password and password != self.allowed_password:
            return paramiko.common.AUTH_FAILED
        self.username = username
        return AUTH_SUCCESSFUL

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes) -> bool:
        self.has_pty = True
        return True

    def check_channel_shell_request(self, channel) -> bool:
        self.request_type = "shell"
        self.request_event.set()
        return True

    def check_channel_exec_request(self, channel, command: bytes) -> bool:
        self.request_type = "exec"
        self.exec_command = command.decode("utf-8", errors="replace") if isinstance(command, bytes) else str(command)
        self.request_event.set()
        return True


class SSHAdapter(ProtocolAdapter):
    def __init__(
        self,
        *,
        host: str,
        port: int,
        asset_store: AssetStore,
        strategy: DefenseStrategy,
        telemetry: TelemetryRecorder,
        rsa_key_path: str | Path,
        banner: str = DEFAULT_SSH_BANNER,
        allowed_username: str | None = "user",
        allowed_password: str | None = "lab-test",
    ):
        self.host = host
        self.port = port
        self.banner = banner
        self.allowed_username = allowed_username
        self.allowed_password = allowed_password
        self.host_key = _load_or_create_rsa_key(Path(rsa_key_path))
        self.runtime = VfsOverlayRuntime(
            asset_store=asset_store,
            strategy=strategy,
            telemetry=telemetry,
            protocol=ProtocolType.SSH,
        )
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None

    def _handle_shell(self, channel: paramiko.Channel, session_key: str, user: str) -> None:
        hostname = self.runtime.asset_store.manifest.hostname
        state = self.runtime.get_or_create_session(session_key, user=user)
        prompt = f"{user}@{hostname}:{state.cwd}$ "
        try:
            channel.sendall(
                f"Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-179-generic x86_64)\r\n\r\n{prompt}".encode("utf-8")
            )
        except Exception:
            return

        buf = ""
        while not self._stop_event.is_set():
            try:
                data = channel.recv(1)
                if not data:
                    break
                ch = data.decode("utf-8", errors="ignore")
                if ch in ("\r", "\n"):
                    channel.sendall(b"\r\n")
                    cmd = buf.strip()
                    buf = ""
                    if cmd.lower() in ("exit", "logout"):
                        channel.sendall(b"logout\r\n")
                        break
                    if cmd:
                        out, _, _ = self.runtime.execute_command(session_key, cmd, user=user)
                        if out:
                            channel.sendall(out.replace("\n", "\r\n").encode("utf-8"))
                    prompt = f"{user}@{hostname}:{state.cwd}$ "
                    channel.sendall(prompt.encode("utf-8"))
                elif ch in ("\b", "\x7f"):
                    if buf:
                        buf = buf[:-1]
                        channel.sendall(b"\b \b")
                elif ch == "\x03":
                    buf = ""
                    channel.sendall(f"^C\r\n{prompt}".encode("utf-8"))
                elif ch == "\x04" and not buf:
                    channel.sendall(b"logout\r\n")
                    break
                else:
                    buf += ch
                    channel.sendall(ch.encode("utf-8"))
            except Exception:
                break

    def _handle_client(self, client: socket.socket, addr: tuple[str, int]) -> None:
        transport: paramiko.Transport | None = None
        channel: paramiko.Channel | None = None
        try:
            transport = paramiko.Transport(client)
            transport.local_version = self.banner
            transport.banner_timeout = 15
            transport.handshake_timeout = 15
            transport.add_server_key(self.host_key)

            handler = _SSHServerHandler(
                allowed_username=self.allowed_username,
                allowed_password=self.allowed_password,
            )
            try:
                transport.start_server(server=handler)
            except (paramiko.SSHException, EOFError, OSError):
                return

            channel = transport.accept(30)
            if channel is None:
                return

            handler.request_event.wait(timeout=10.0)
            if handler.request_type is None:
                return

            session_key = f"ssh_{addr[0]}"
            if handler.request_type == "exec":
                out, rc, _ = self.runtime.execute_command(
                    session_key,
                    handler.exec_command or "",
                    user=handler.username,
                )
                if out:
                    payload = out.replace("\n", "\r\n") if handler.has_pty else out
                    channel.sendall(payload.encode("utf-8"))
                channel.send_exit_status(rc)
            else:
                self._handle_shell(channel, session_key, handler.username)
        except Exception:
            pass
        finally:
            try:
                if channel is not None and not channel.closed:
                    channel.close()
            except Exception:
                pass
            try:
                if transport is not None and transport.is_active():
                    time.sleep(0.03)
                    transport.close()
                elif transport is not None:
                    transport.close()
            except Exception:
                pass
            try:
                client.close()
            except Exception:
                pass

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(1.0)
        sock.bind((self.host, self.port))
        sock.listen(64)
        self._sock = sock
        try:
            while not self._stop_event.is_set():
                try:
                    client, addr = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    continue
                t = threading.Thread(target=self._handle_client, args=(client, addr), daemon=True)
                t.start()
        finally:
            sock.close()

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
