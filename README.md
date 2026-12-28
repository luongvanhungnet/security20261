# SentinelNet · Live Zeek + MLP v4 (SSH)

> **Bài Tập lớn · Nhập môn an toàn thông tin**
>
> **Nhóm 30** · **GVHD: Nguyễn Linh Giang**
>
> **Đề tài 13:** Tìm hiểu về hệ thống phát hiện xâm nhập dựa trên Zeek

SentinelNet là hệ thống phát hiện xâm nhập mạng trực tiếp (Live IDS) sử dụng **Zeek** để quét lưu lượng trên máy chủ kết nối qua SSH (`dev-server-4g`), chấm điểm bằng mô hình **PyTorch MLP v4 (`no_ttl`, 39 đặc trưng + Post-hoc Logit Adjustment)** từ [`ML_20261`](https://github.com/luongvanhungnet/ML_20261) kết hợp luật cửa sổ trượt Zeek, và hiển thị kết quả trên **trang HTML riêng qua đường hầm SSH** (port hiển thị HTML được loại trừ hoàn toàn khỏi Zeek).

## Kiến trúc luồng duy nhất

```text
Lưu lượng trên dev-server-4g (interface tailscale0, BPF: not port 8585)
  │
  ▼
Zeek (zeek/json-logs.zeek) ──► runtime/zeek/conn.log (JSON Lines)
  │
  ▼
LiveZeekMonitor (bỏ qua mọi kết nối chạm port 8585)
  ├── Trích xuất 39 đặc trưng UNSW-NB15 no_ttl (sentinelnet/zeek_features.py)
  ├── Dự đoán 10 lớp bằng MLP v4 + Logit Adjustment (sentinelnet/mlp_v4.py)
  └── Luật cửa sổ trượt theo IP nguồn (sentinelnet/rule_engine.py)
  │
  ▼
HTTP Server nội bộ 127.0.0.1:8585 (app/server.py + app/index.html)
  │
  ▼  SSH Local Port Forwarding (ssh -N -L 8585:127.0.0.1:8585 dev-server-4g)
Trình duyệt máy cá nhân: http://127.0.0.1:8585/
```

## Cài đặt môi trường

Dùng Python 3.12 với `scikit-learn==1.6.1` (khớp phiên bản lưu preprocessor của MLP v4):

```bash
python3.12 -m venv .venv-mlp
.venv-mlp/bin/python -m pip install -r requirements.txt
```

## Cách chạy luồng Live qua SSH `dev-server-4g`

### Bước 1: Chạy Zeek quét trực tiếp trên `dev-server-4g` (loại trừ port HTML `8585`)

Kết nối vào `dev-server-4g` (`ssh dev-server-4g`) và chạy:

```bash
./scripts/start_zeek.sh
```

Script tự động:
- Quét trên giao diện `tailscale0` (tùy chỉnh qua `ZEEK_IFACE`).
- Nếu đang ở trong phiên SSH, tự lấy cặp IP client/server từ `$SSH_CONNECTION` để gom phạm vi quét.
- **Luôn thêm `not port 8585`** (tùy chỉnh qua `UI_PORT`) vào bộ lọc BPF để lưu lượng trang HTML không bị tính cho Zeek.
- Ghi log JSON ra `runtime/zeek/conn.log`.

Hoặc xem lệnh Zeek + lệnh SSH tunnel tương ứng bất kỳ lúc nào:

```bash
.venv-mlp/bin/python -m sentinelnet zeek-cmd --port 8585 --interface tailscale0
```

### Bước 2: Chạy trang HTML hiển thị trực tiếp trên `dev-server-4g`

Ở một terminal khác trên `dev-server-4g`:

```bash
.venv-mlp/bin/python -m sentinelnet serve --host 127.0.0.1 --port 8585 --conn-log runtime/zeek/conn.log
```

Server chỉ bind `127.0.0.1:8585` và tự động lọc bỏ mọi bản ghi có `orig_p == 8585` hoặc `resp_p == 8585` như lớp bảo vệ thứ hai.

### Bước 3: Mở đường hầm SSH từ máy cá nhân để xem trang HTML

Trên máy cá nhân:

```bash
ssh -N -L 8585:127.0.0.1:8585 dev-server-4g
```

Sau đó mở trình duyệt tại `http://127.0.0.1:8585/`.

## Kiểm tra nhanh một tệp `conn.log` qua CLI

```bash
.venv-mlp/bin/python -m sentinelnet inspect runtime/zeek/conn.log --exclude-port 8585
```

## Model AI (MLP v4)

Trọng số và bộ tiền xử lý nằm trong `artifacts/mlp_v4/`:
- `best_unsw_nb15_mlp_v4_no_ttl.pt`: PyTorch `TabularMLP(256, 128, 64)` + `tau` và `log_priors` cho Post-hoc Logit Adjustment.
- `preprocessor_v4_no_ttl.joblib`: `ColumnTransformer` (`SimpleImputer` + `QuantileTransformer` + `OneHotEncoder`) cho đúng **39 đặc trưng `no_ttl`** (đã bỏ `sttl`, `dttl`, `ct_state_ttl`).
- `metrics.json`: Kết quả đánh giá trên Grouped Validation và Official Test của UNSW-NB15.

## Kiểm thử

```bash
.venv-mlp/bin/python -m unittest discover -s tests -v
```
