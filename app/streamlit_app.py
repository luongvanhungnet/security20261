"""Local PCAP inspection with the frozen SentinelNet hybrid threshold."""

from dataclasses import asdict
from pathlib import Path
from subprocess import CalledProcessError
from tempfile import TemporaryDirectory

import pandas as pd
import streamlit as st

from sentinelnet.hybrid_pipeline import CaptureDetection, detect_pcap
from sentinelnet.iot23 import LABELS

_SAMPLE_DIR = Path(__file__).resolve().parent.parent / "examples" / "pcap"
_SCORE_COLUMNS = {
    "Điểm luật": "rule_score",
    "Xác suất ML": "ml_probability",
    "Điểm hybrid": "hybrid_score",
}
_LABEL_NAMES = {value: name for name, value in LABELS.items()}


def main() -> None:
    st.set_page_config(page_title="SentinelNet", layout="wide")
    st.title("SentinelNet")
    source = st.radio("Nguồn PCAP", ("PCAP mẫu", "Đường dẫn cục bộ", "Tải tệp lên"), horizontal=True)
    with st.form("capture"):
        path = None
        upload = None
        if source == "PCAP mẫu":
            samples = sorted(path.name for path in _SAMPLE_DIR.glob("*.pcap"))
            sample = st.selectbox("Tệp mẫu", samples)
            if sample:
                path = _SAMPLE_DIR / sample
        elif source == "Đường dẫn cục bộ":
            local_path = st.text_input("Đường dẫn PCAP").strip()
            if local_path:
                path = Path(local_path).expanduser()
        else:
            upload = st.file_uploader("Tệp PCAP", type=["pcap", "pcapng"])
        submitted = st.form_submit_button("Phân tích PCAP")

    if submitted:
        st.session_state.pop("capture_detection", None)
        try:
            with st.spinner("Đang phân tích kết nối…"):
                if upload is not None:
                    with TemporaryDirectory(prefix="sentinelnet-upload-") as temporary:
                        uploaded_path = Path(temporary) / "upload.pcap"
                        uploaded_path.write_bytes(upload.getbuffer())
                        result = detect_pcap(uploaded_path, capture_id=Path(upload.name).stem)
                elif path is not None:
                    result = detect_pcap(path)
                else:
                    st.error("Hãy chọn hoặc nhập một tệp PCAP.")
                    return
            st.session_state.capture_detection = result
        except (OSError, ValueError, CalledProcessError) as error:
            st.error(f"Phân tích thất bại. {error}")
            return

    if "capture_detection" in st.session_state:
        show_detection(st.session_state.capture_detection)


def show_detection(result: CaptureDetection) -> None:
    total, alerts = st.columns(2)
    total.metric("Tổng số kết nối", len(result.detections))
    alerts.metric("Số cảnh báo", sum(
        row.predicted_label == LABELS["Malicious"] for row in result.detections
    ))
    st.caption(f"Nguồn log **{result.log_source}** · Ngưỡng hybrid **{result.thresholds.hybrid}**")
    if result.normalization.rejected:
        reasons = ", ".join(f"{reason} ({count})" for reason, count in result.normalization.reasons.items())
        st.warning(f"Đã loại {result.normalization.rejected} dòng conn.log. {reasons}")

    score_type = st.selectbox("Điểm dùng để lọc", tuple(_SCORE_COLUMNS))
    minimum, maximum = st.slider("Khoảng điểm", 0.0, 1.0, (0.0, 1.0), step=0.01)
    score_column = _SCORE_COLUMNS[score_type]
    visible = [
        (connection, score)
        for connection, score in zip(result.connections, result.detections, strict=True)
        if minimum <= getattr(score, score_column) <= maximum
    ]
    if visible:
        table = pd.DataFrame([
            {
                "capture_id": score.capture_id,
                "uid": score.uid,
                "proto": connection.proto,
                "resp_p": connection.resp_p,
                "rule_score": score.rule_score,
                "ml_probability": score.ml_probability,
                "hybrid_score": score.hybrid_score,
                "predicted_label": _LABEL_NAMES[score.predicted_label],
            }
            for connection, score in visible
        ])
        st.dataframe(table, hide_index=True, width="stretch")
    else:
        st.info("Không có kết nối trong khoảng điểm đã chọn.")

    st.subheader("Bằng chứng cảnh báo")
    alert_rows = [(connection, score) for connection, score in visible
                  if score.predicted_label == LABELS["Malicious"]]
    if not alert_rows:
        st.info("Không có cảnh báo trong khoảng điểm đã chọn.")
        return

    selected = st.selectbox(
        "Kết nối cảnh báo", range(len(alert_rows)),
        format_func=lambda index: f"{alert_rows[index][1].uid} · "
        f"{alert_rows[index][0].orig_h} → {alert_rows[index][0].resp_h}",
    )
    connection, score = alert_rows[selected]
    if score.matched_rules:
        st.dataframe(pd.DataFrame(asdict(match) for match in score.matched_rules),
                     hide_index=True, width="stretch")
    else:
        st.caption("Không có luật khớp.")
    st.json(asdict(connection), expanded=True)


if __name__ == "__main__":
    main()
