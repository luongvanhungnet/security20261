"""Run Zeek offline, with fixture logs for the bundled Day 1 capture."""

import hashlib
import shutil
import subprocess
from pathlib import Path
from typing import Literal

_PROJECT_DIR = Path(__file__).resolve().parent.parent
_JSON_POLICY = _PROJECT_DIR / "zeek" / "json-logs.zeek"
_SAMPLE_LOGS = _PROJECT_DIR / "examples" / "zeek" / "day01-tcp-dns"
_SAMPLE_SHA256 = "3de511fd4c82c80b09c55ba8998fa43f137d2bed795fcad72f5b222300318614"
LOG_FILES = ("conn.log", "dns.log")
LogSource = Literal["zeek", "sample"]


def extract_logs(
    pcap: Path, work_dir: Path, *, require_conn_log: bool = False
) -> LogSource:
    """Write conn.log and dns.log into an empty staging directory."""
    pcap = pcap.resolve(strict=True)
    if not pcap.is_file():
        raise ValueError(f"PCAP is not a file: {pcap}")

    zeek = shutil.which("zeek")
    if zeek:
        subprocess.run(
            [str(Path(zeek).resolve()), "-r", str(pcap), str(_JSON_POLICY)],
            cwd=work_dir,
            check=True,
        )
        if require_conn_log and not (work_dir / "conn.log").is_file():
            raise FileNotFoundError("Zeek did not produce conn.log for this capture")
        for filename in LOG_FILES:
            (work_dir / filename).touch()
        return "zeek"

    with pcap.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    if digest != _SAMPLE_SHA256:
        raise ValueError(
            "zeek was not found in PATH; the fallback requires the bundled "
            "Day 1 PCAP (examples/pcap/day01-tcp-dns.pcap)"
        )
    for filename in LOG_FILES:
        shutil.copyfile(_SAMPLE_LOGS / filename, work_dir / filename)
    return "sample"
