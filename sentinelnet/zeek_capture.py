"""Zeek live capture & SSH tunnel command helpers for dev-server-4g."""

from dataclasses import dataclass
import os
from pathlib import Path
import shlex
import shutil
import subprocess


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ZEEK_SCRIPT = ROOT / "zeek" / "json-logs.zeek"
DEFAULT_RUNTIME_DIR = ROOT / "runtime" / "zeek"
DEFAULT_CONN_LOG = DEFAULT_RUNTIME_DIR / "conn.log"
DEFAULT_SSH_HOST = "dev-server-4g"
DEFAULT_INTERFACE = "tailscale0"
DEFAULT_UI_PORT = 8585


def find_zeek_binary() -> str:
    for candidate in ("/opt/zeek/bin/zeek", shutil.which("zeek")):
        if candidate and Path(candidate).is_file():
            return candidate
    return "/opt/zeek/bin/zeek"


def interface_has_ip(interface: str, ip_addr: str) -> bool:
    """Return True if ip_addr is currently assigned to the given network interface."""
    try:
        output = subprocess.check_output(
            ["ip", "-o", "addr", "show", "dev", interface],
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError):
        return False
    return f" {ip_addr}/" in output


def detect_ssh_endpoints(
    env: dict[str, str] | None = None,
    *,
    interface: str | None = None,
) -> tuple[str | None, str | None]:
    """Return (client_ip, server_ip) from $SSH_CONNECTION if running over SSH.

    When interface is provided, only returns the SSH endpoints if server_ip
    actually belongs to that interface (preventing LAN/Tailscale mismatch).
    """
    source = os.environ if env is None else env
    raw = source.get("SSH_CONNECTION", "").strip()
    parts = raw.split()
    if len(parts) >= 4:
        client_ip, server_ip = parts[0], parts[2]
        if interface is None or interface_has_ip(interface, server_ip):
            return client_ip, server_ip
    return None, None


def build_bpf_filter(
    exclude_port: int,
    *,
    client_ip: str | None = None,
    server_ip: str | None = None,
) -> str:
    """Build a BPF filter that always excludes the HTML dashboard port."""
    clauses: list[str] = []
    if client_ip and server_ip:
        clauses.append(f"host {client_ip} and host {server_ip}")
    elif client_ip:
        clauses.append(f"host {client_ip}")
    elif server_ip:
        clauses.append(f"host {server_ip}")
    clauses.append(f"not port {exclude_port}")
    return " and ".join(clauses)


@dataclass(frozen=True, slots=True)
class CapturePlan:
    ssh_host: str
    interface: str
    ui_port: int
    exclude_port: int
    conn_log: Path
    bpf_filter: str
    zeek_command: str
    ssh_tunnel_command: str


def build_capture_plan(
    *,
    ssh_host: str = DEFAULT_SSH_HOST,
    interface: str = DEFAULT_INTERFACE,
    ui_port: int = DEFAULT_UI_PORT,
    exclude_port: int | None = None,
    conn_log: Path = DEFAULT_CONN_LOG,
    client_ip: str | None = None,
    server_ip: str | None = None,
    zeek_script: Path = DEFAULT_ZEEK_SCRIPT,
) -> CapturePlan:
    port_to_exclude = ui_port if exclude_port is None else exclude_port
    log_path = Path(conn_log).expanduser().resolve()
    log_dir = log_path.parent
    bpf = build_bpf_filter(port_to_exclude, client_ip=client_ip, server_ip=server_ip)
    zeek_bin = find_zeek_binary()
    zeek_cmd = (
        f"mkdir -p {shlex.quote(str(log_dir))} && cd {shlex.quote(str(log_dir))} && "
        f"sudo {shlex.quote(zeek_bin)} -i {shlex.quote(interface)} "
        f"-f {shlex.quote(bpf)} {shlex.quote(str(zeek_script.resolve()))}"
    )
    ssh_cmd = f"ssh -N -L {ui_port}:127.0.0.1:{ui_port} {shlex.quote(ssh_host)}"
    return CapturePlan(
        ssh_host=ssh_host,
        interface=interface,
        ui_port=ui_port,
        exclude_port=port_to_exclude,
        conn_log=log_path,
        bpf_filter=bpf,
        zeek_command=zeek_cmd,
        ssh_tunnel_command=ssh_cmd,
    )
