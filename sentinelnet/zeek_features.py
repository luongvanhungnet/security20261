"""Convert live Zeek conn.log connections into the 39 UNSW-NB15 no_ttl features for MLP v4."""

from collections import deque
from collections.abc import Sequence

import numpy as np
import pandas as pd

from .connection import Connection

# Exact 39 features used by MLP v4 (no_ttl: drops sttl, dttl, ct_state_ttl)
MLP_V4_FEATURES: tuple[str, ...] = (
    "dur",
    "proto",
    "service",
    "state",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sload",
    "dload",
    "sloss",
    "dloss",
    "sinpkt",
    "dinpkt",
    "sjit",
    "djit",
    "swin",
    "stcpb",
    "dtcpb",
    "dwin",
    "tcprtt",
    "synack",
    "ackdat",
    "smean",
    "dmean",
    "trans_depth",
    "response_body_len",
    "ct_srv_src",
    "ct_dst_ltm",
    "ct_src_dport_ltm",
    "ct_dst_sport_ltm",
    "ct_dst_src_ltm",
    "is_ftp_login",
    "ct_ftp_cmd",
    "ct_flw_http_mthd",
    "ct_src_ltm",
    "ct_srv_dst",
    "is_sm_ips_ports",
)

CT_WINDOW = 100

_ZEEK_TO_UNSW_STATE: dict[str, str] = {
    "SF": "FIN",
    "S0": "REQ",
    "REJ": "RST",
    "RSTO": "RST",
    "RSTR": "RST",
    "RSTOS0": "RST",
    "RSTRH": "RST",
    "S1": "CON",
    "S2": "CON",
    "S3": "CON",
    "SH": "CON",
    "SHR": "CON",
    "OTH": "INT",
}


def map_zeek_state(conn_state: str | None) -> str:
    if not conn_state:
        return "INT"
    return _ZEEK_TO_UNSW_STATE.get(conn_state.upper(), "INT")


def normalize_service(service: str | None) -> str:
    if not service or not service.strip():
        return "-"
    # Zeek can emit comma-separated services like "ssl,http"; use primary service.
    return service.split(",", 1)[0].strip().lower() or "-"


def connections_to_unsw_frame(connections: Sequence[Connection]) -> pd.DataFrame:
    """Build a 39-column DataFrame matching MLP v4 no_ttl schema from Zeek connections."""
    if not connections:
        return pd.DataFrame(columns=MLP_V4_FEATURES)

    window: deque[tuple[str, int, str, int, str]] = deque(maxlen=CT_WINDOW)
    records: list[dict[str, object]] = []

    for conn in connections:
        proto = conn.proto.lower()
        service = normalize_service(conn.service)
        state = map_zeek_state(conn.conn_state)

        dur = float(conn.duration) if conn.duration is not None else 0.0
        spkts = float(conn.orig_pkts) if conn.orig_pkts is not None else 0.0
        dpkts = float(conn.resp_pkts) if conn.resp_pkts is not None else 0.0
        sbytes = float(
            conn.orig_ip_bytes
            if conn.orig_ip_bytes is not None
            else (conn.orig_bytes if conn.orig_bytes is not None else 0)
        )
        dbytes = float(
            conn.resp_ip_bytes
            if conn.resp_ip_bytes is not None
            else (conn.resp_bytes if conn.resp_bytes is not None else 0)
        )

        if dur > 0.0:
            rate = (spkts + dpkts) / dur
            sload = (sbytes * 8.0) / dur
            dload = (dbytes * 8.0) / dur
            sinpkt = (dur * 1000.0) / spkts if spkts > 0 else 0.0
            dinpkt = (dur * 1000.0) / dpkts if dpkts > 0 else 0.0
        else:
            rate = 0.0
            sload = 0.0
            dload = 0.0
            sinpkt = 0.0
            dinpkt = 0.0

        smean = sbytes / spkts if spkts > 0 else 0.0
        dmean = dbytes / dpkts if dpkts > 0 else 0.0

        # Add current connection to 100-connection sliding window (UNSW-NB15 ct_* semantics)
        key = (conn.orig_h, conn.orig_p, conn.resp_h, conn.resp_p, service)
        window.append(key)

        ct_srv_src = sum(1 for item in window if item[0] == conn.orig_h and item[4] == service)
        ct_dst_ltm = sum(1 for item in window if item[2] == conn.resp_h)
        ct_src_dport_ltm = sum(1 for item in window if item[0] == conn.orig_h and item[3] == conn.resp_p)
        ct_dst_sport_ltm = sum(1 for item in window if item[2] == conn.resp_h and item[1] == conn.orig_p)
        ct_dst_src_ltm = sum(1 for item in window if item[0] == conn.orig_h and item[2] == conn.resp_h)
        ct_src_ltm = sum(1 for item in window if item[0] == conn.orig_h)
        ct_srv_dst = sum(1 for item in window if item[2] == conn.resp_h and item[4] == service)

        is_sm_ips_ports = 1 if (conn.orig_h == conn.resp_h and conn.orig_p == conn.resp_p) else 0
        is_tcp = proto == "tcp"

        # Fields not directly present in Zeek conn.log are left as NaN for the
        # fitted SimpleImputer(strategy="median") inside MLP v4's preprocessor.
        records.append({
            "dur": dur,
            "proto": proto,
            "service": service,
            "state": state,
            "spkts": spkts,
            "dpkts": dpkts,
            "sbytes": sbytes,
            "dbytes": dbytes,
            "rate": rate,
            "sload": sload,
            "dload": dload,
            "sloss": 0.0 if conn.missed_bytes == 0 else np.nan,
            "dloss": 0.0 if conn.missed_bytes == 0 else np.nan,
            "sinpkt": sinpkt,
            "dinpkt": dinpkt,
            "sjit": np.nan,
            "djit": np.nan,
            "swin": np.nan if is_tcp else 0.0,
            "stcpb": np.nan if is_tcp else 0.0,
            "dtcpb": np.nan if is_tcp else 0.0,
            "dwin": np.nan if is_tcp else 0.0,
            "tcprtt": np.nan if is_tcp else 0.0,
            "synack": np.nan if is_tcp else 0.0,
            "ackdat": np.nan if is_tcp else 0.0,
            "smean": smean,
            "dmean": dmean,
            "trans_depth": 1.0 if service == "http" else 0.0,
            "response_body_len": 0.0,
            "ct_srv_src": float(ct_srv_src),
            "ct_dst_ltm": float(ct_dst_ltm),
            "ct_src_dport_ltm": float(ct_src_dport_ltm),
            "ct_dst_sport_ltm": float(ct_dst_sport_ltm),
            "ct_dst_src_ltm": float(ct_dst_src_ltm),
            "is_ftp_login": 1.0 if service == "ftp" else 0.0,
            "ct_ftp_cmd": 1.0 if service == "ftp" else 0.0,
            "ct_flw_http_mthd": 1.0 if service == "http" else 0.0,
            "ct_src_ltm": float(ct_src_ltm),
            "ct_srv_dst": float(ct_srv_dst),
            "is_sm_ips_ports": float(is_sm_ips_ports),
        })

    return pd.DataFrame(records, columns=MLP_V4_FEATURES)
