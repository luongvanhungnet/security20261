# Lệnh Zeek trong SentinelNet

Chạy các lệnh dưới đây từ thư mục gốc dự án.

## Kích hoạt môi trường Python

Nếu chưa có thư mục `.venv`, tạo môi trường bằng Python 3.11 trở lên.

```bash
python3 -m venv .venv
```

Kích hoạt môi trường trong Bash và cài các thư viện của dự án nếu chưa cài.

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Khi mở terminal mới, chạy lại `source .venv/bin/activate`. Dùng `deactivate` để thoát môi trường. Zeek là chương trình riêng và cần có trong `PATH` để đọc PCAP trực tiếp.

## Kiểm tra Zeek

```bash
command -v zeek
zeek --version
```

## Đọc PCAP và ghi log JSON

SentinelNet gọi Zeek với `-r` để đọc PCAP ngoại tuyến và nạp chính sách [json-logs.zeek](../zeek/json-logs.zeek). Chạy trong thư mục tạm để giữ log của mỗi lần phân tích riêng biệt.

```bash
project_dir="$PWD"
zeek_log_dir="$(mktemp -d)"
(
  cd "$zeek_log_dir" &&
  zeek -r "$project_dir/examples/pcap/day01-tcp-dns.pcap" \
    "$project_dir/zeek/json-logs.zeek"
)

python - "$zeek_log_dir/conn.log" <<'PY'
import sys
import pandas as pd

log = pd.read_json(sys.argv[1], lines=True)
table = pd.DataFrame({
    "Nguồn": log["id.orig_h"] + ":" + log["id.orig_p"].astype(str),
    "Đích": log["id.resp_h"] + ":" + log["id.resp_p"].astype(str),
    "Giao thức": log["proto"].str.upper(),
    "Thời lượng (s)": log["duration"],
    "Gói đi/về": log["orig_pkts"].astype(str) + "/" + log["resp_pkts"].astype(str),
    "Trạng thái": log["conn_state"],
})
print(table.to_string(index=False))
PY
```

`conn.log` chứa bản ghi kết nối. `dns.log` được tạo khi Zeek ghi nhận giao dịch DNS. Mỗi dòng log là một đối tượng JSON.

```bash
head -n 3 "$zeek_log_dir/conn.log"
head -n 3 "$zeek_log_dir/dns.log"
```

## Trích xuất và chuẩn hóa bằng CLI SentinelNet

```bash
python -m sentinelnet run examples/pcap/day01-tcp-dns.pcap \
  --output-dir out/day02
```

Lệnh ghi `conn.log`, `dns.log`, `connections.jsonl` và `normalization-report.json`. Nếu thiếu Zeek trong `PATH`, CLI có thể dùng log đi kèm cho PCAP mẫu Ngày 1. Với các PCAP khác, CLI cần Zeek.

## Chuẩn hóa log Zeek có sẵn

```bash
python -m sentinelnet normalize "$zeek_log_dir/conn.log" \
  --capture-id day01-tcp-dns \
  --output "$zeek_log_dir/connections.jsonl"
```

Lệnh `normalize` hỗ trợ cả JSON Lines và TSV có header `#fields`. Xem [bài Ngày 2](day02-zeek-logs.md) để biết schema và cách đối chiếu hai log bằng `uid`.
