# Ngày 3 — Phát hiện theo luật

SentinelNet chấm điểm từng kết nối theo các kết nối gần nhất từ cùng IP nguồn (`orig_h`). Ba luật dùng chung [cấu hình mặc định](../configs/rules.json).

| Mã luật | Giá trị đo trong cửa sổ | Ngưỡng mặc định |
| --- | --- | --- |
| `HIGH_CONNECTION_RATE` | Tổng số kết nối từ IP nguồn | 100 kết nối |
| `DISTINCT_DESTINATION_PORTS` | Số giá trị `resp_p` khác nhau từ IP nguồn | 20 cổng |
| `HIGH_FAILURE_RATE` | Số kết nối có `conn_state` trong `failure_states` chia cho tổng số kết nối từ IP nguồn | 0,60 |

Luật khớp khi giá trị đo bằng hoặc vượt ngưỡng và cửa sổ có ít nhất `min_samples` kết nối. Mặc định cần 10 mẫu cho cả ba luật. Các trạng thái thất bại mặc định là `S0`, `REJ`, `RSTOS0`, `RSTRH`, `SH` và `SHR`. Kết nối thiếu `conn_state` vẫn góp một mẫu vào mẫu số. Cổng đích được đếm theo số cổng, dùng chung giữa các IP đích và giao thức. Các ngưỡng là giá trị khởi điểm của dự án.

## Thứ tự và cửa sổ

Engine nhóm dữ liệu theo `capture_id` và xử lý các capture theo thứ tự xuất hiện lần đầu. Trong mỗi capture, engine sắp xếp theo `ts` tăng dần rồi theo `uid` tăng dần. Các dòng trùng cả timestamp và UID giữ thứ tự đầu vào. Khi chuyển capture, mọi cửa sổ bắt đầu lại từ rỗng.

Khi chấm điểm một kết nối ở thời điểm `t`, cửa sổ chứa các kết nối đã xử lý thuộc cùng IP nguồn có timestamp từ `t - window_seconds` đến `t`, kể cả kết nối hiện tại và bản ghi ở đúng biên trái. Mặc định `window_seconds = 60`. Với các kết nối cùng timestamp, kết quả của mỗi dòng chỉ dùng các dòng đã đi qua theo thứ tự trên.

Mỗi kết nối hợp lệ sinh một dòng JSON có `capture_id`, `uid`, `ts`, `orig_h`, `rule_score` và `matches`. Mỗi phần tử trong `matches` có `rule_id`, `value` và `threshold`. Điểm `rule_score` bằng số luật khớp chia cho 3, kể cả khi cửa sổ chưa đủ mẫu.

## Chạy từ dòng lệnh

Chạy từ thư mục gốc dự án với Python 3.11 trở lên. Với log Zeek JSON Lines hoặc TSV có header `#fields`, dùng lệnh sau. Nếu bỏ `--capture-id`, CLI dùng tên tệp bỏ phần mở rộng.

```bash
python3 -m sentinelnet rules examples/zeek/day01-tcp-dns/conn.log \
  --capture-id day01-tcp-dns
```

Để dùng kết quả chuẩn hóa của Ngày 2, chỉ định định dạng đầu vào.

```bash
python3 -m sentinelnet rules out/day02/connections.jsonl --input-format normalized
```

Dùng `--config đường/dẫn/rules.json` để chọn cấu hình khác. Cửa sổ, hai ngưỡng đếm và số mẫu tối thiểu là số nguyên dương. Ngưỡng tỷ lệ thuộc khoảng `(0, 1]` và danh sách trạng thái thất bại chứa ít nhất một chuỗi có nội dung.

Kết quả JSON Lines được ghi ra stdout. Báo cáo `accepted`, `rejected` và `reasons` được ghi ra stderr. Có thể lưu riêng kết quả bằng chuyển hướng `> rule-results.jsonl`.

## Đọc kết quả trên log mẫu

Trong [log mẫu Ngày 1](../examples/zeek/day01-tcp-dns/conn.log), IP nguồn `192.0.2.10` kết nối đến cổng 53 qua UDP rồi đến cổng 8080 qua TCP sau 0,25 giây. Khi xử lý dòng TCP, cửa sổ có 2 kết nối, 2 cổng đích và tỷ lệ thất bại bằng 0 vì cả hai dòng có `conn_state=SF`. CLI trả về 2 dòng có `rule_score=0.0` và `matches=[]`. Báo cáo có 2 dòng hợp lệ và 0 dòng bị loại.

## Fixture và kiểm thử

[Bộ fixture](../tests/fixtures/rules/cases.json) dùng [cấu hình kiểm thử](../tests/fixtures/rules/config.json) để kiểm tra bằng ít dòng dữ liệu. Mỗi dòng fixture có dạng `[timestamp, cổng đích, trạng thái]`. Kết quả dự kiến của dòng cuối gồm điểm luật và các bộ `[mã luật, giá trị đo, ngưỡng]`. Mỗi luật có ca khớp và ca không khớp. Bộ test còn kiểm tra biên cửa sổ, mẫu tối thiểu, phân tách IP nguồn, reset theo capture, thứ tự khi trùng timestamp và cả hai định dạng đầu vào CLI.

```bash
python3 -m unittest discover -s tests -v
```
