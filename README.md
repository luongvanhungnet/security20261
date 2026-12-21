# SentinelNet

> **Bài Tập lớn · Nhập môn an toàn thông tin**
>
> **Nhóm 30** · **GVHD: Nguyễn Linh Giang**
>
> **Đề tài 13:** Tìm hiểu về hệ thống phát hiện xâm nhập dựa trên Zeek

SentinelNet là demo IDS ngoại tuyến. Dự án đọc PCAP qua Zeek, chấm điểm từng kết nối bằng luật và mô hình nhị phân, rồi hiển thị cảnh báo kèm bằng chứng trên Streamlit.

## Mục lục

- [Đặc tả SentinelNet](docs/specification.md)
- [Ngày 1 — Nền tảng mạng và bảo mật](docs/day01-network-security.md)
- [Ngày 2 — Zeek và chuẩn hóa log](docs/day02-zeek-logs.md)
- [Ngày 3 — Phát hiện theo luật](docs/day03-rule-engine.md)
- [Ngày 4 — IoT-23 và tập huấn luyện](docs/day04-iot23-dataset.md)
- [Ngày 5 — Random Forest và HistGradientBoosting](docs/day05-models.md)
- [Ngày 6 — Hybrid detection và Streamlit](docs/day06-hybrid-streamlit.md)
- [Ngày 7 — Báo cáo thực nghiệm và bàn giao](docs/day07-report.md)
- [Slide thuyết trình và kịch bản demo](docs/slides.md)
- [Artifact bàn giao](#artifact-bàn-giao)

## Chạy nhanh với artifact bàn giao

Chạy từ thư mục gốc. Dùng môi trường `.venv` của dự án hoặc tạo môi trường mới với Python 3.11 trở lên nếu cần.

```bash
python3 -m venv .venv  # Chỉ chạy nếu chưa có .venv
.venv/bin/python -m pip install -r requirements.txt
```

CLI dùng Zeek nếu có trong `PATH`. Với PCAP Ngày 1, môi trường thiếu Zeek có thể dùng log mẫu đi kèm sau khi kiểm tra SHA-256. PCAP riêng cần Zeek. Tập kết nối có nhãn dùng cho huấn luyện và test là dữ liệu tổng hợp theo định dạng IoT-23.

```bash
.venv/bin/python -m sentinelnet evaluate examples/iot23/prepared/test.jsonl
.venv/bin/python -m sentinelnet detect examples/pcap/day01-tcp-dns.pcap
.venv/bin/python -m streamlit run app/streamlit_app.py
```

`evaluate` mặc định dùng mô hình và ngưỡng bàn giao, đo PCAP Ngày 1 rồi ghi lại `artifacts/evaluation/results.json` và `results.md`. Trong Streamlit, mở URL do lệnh hiển thị, chọn nguồn **PCAP mẫu**, chọn `day01-tcp-dns.pcap` và bấm **Phân tích PCAP**.

## Tái lập toàn bộ quy trình

Các lệnh dùng chung thư mục tạm tạo ở bước đầu. Chạy lần lượt trong một phiên shell.

### 1. Trích xuất log và chạy luật

```bash
run_dir="$(mktemp -d)"
.venv/bin/python -m sentinelnet run examples/pcap/day01-tcp-dns.pcap \
  --output-dir "$run_dir/day02"
.venv/bin/python -m sentinelnet rules "$run_dir/day02/conn.log" \
  --capture-id day01-tcp-dns --config configs/rules.json
.venv/bin/python -m sentinelnet rules "$run_dir/day02/connections.jsonl" \
  --input-format normalized --config configs/rules.json
```

Lệnh `run` ghi `conn.log`, `dns.log`, `connections.jsonl` và `normalization-report.json`. Hai lệnh `rules` minh họa hai định dạng đầu vào tương đương.

### 2. Chuẩn bị dữ liệu và huấn luyện

```bash
.venv/bin/python -m sentinelnet prepare-data examples/iot23/captures \
  --output-dir "$run_dir/prepared" --seed 42
cat "$run_dir/prepared/class-counts.csv"
.venv/bin/python -m sentinelnet train "$run_dir/prepared" \
  --output-dir "$run_dir/models" --seed 42
cat "$run_dir/models/validation.json"
```

### 3. Cố định ngưỡng trên validation, đánh giá test và chạy detect

```bash
.venv/bin/python -m sentinelnet select-thresholds "$run_dir/prepared/validation.jsonl" \
  --artifact "$run_dir/models/selected.joblib" --config configs/rules.json \
  --output "$run_dir/thresholds.json"
.venv/bin/python -m sentinelnet evaluate "$run_dir/prepared/test.jsonl" \
  --artifact "$run_dir/models/selected.joblib" --thresholds "$run_dir/thresholds.json" \
  --config configs/rules.json --pcap examples/pcap/day01-tcp-dns.pcap \
  --output-dir "$run_dir/evaluation"
cat "$run_dir/evaluation/results.md"
.venv/bin/python -m sentinelnet detect examples/pcap/day01-tcp-dns.pcap \
  --artifact "$run_dir/models/selected.joblib" --thresholds "$run_dir/thresholds.json" \
  --config configs/rules.json
```

Ứng dụng Streamlit dùng artifact bàn giao và có thể chạy ngay bằng lệnh ở phần **Chạy nhanh với artifact bàn giao**.

## Artifact bàn giao

| Hạng mục | Tệp |
| --- | --- |
| Mã nguồn | [CLI và pipeline](sentinelnet/), [ứng dụng Streamlit](app/streamlit_app.py), [kiểm thử](tests/) |
| Đầu vào demo | [PCAP TCP/DNS](examples/pcap/day01-tcp-dns.pcap), [Zeek logs](examples/zeek/day01-tcp-dns/), [cấu hình luật](configs/rules.json) |
| Dữ liệu | [Các tập JSONL và bộ tiền xử lý](examples/iot23/prepared/), [schema](examples/iot23/prepared/schema.json), [manifest chia capture](examples/iot23/prepared/split-manifest.json), [số mẫu theo lớp](examples/iot23/prepared/class-counts.csv) |
| Mô hình và ngưỡng | [Random Forest](artifacts/models/rf.joblib), [HGB](artifacts/models/hgb.joblib), [mô hình đã chọn](artifacts/models/selected.joblib), [kết quả validation](artifacts/models/validation.json), [ngưỡng cố định](artifacts/thresholds.json) |
| Kết quả test | [JSON](artifacts/evaluation/results.json), [bảng Markdown](artifacts/evaluation/results.md), [báo cáo Ngày 7](docs/day07-report.md), [slide](docs/slides.md) |

## Kiểm thử

```bash
.venv/bin/python -m unittest discover -s tests -v
```
