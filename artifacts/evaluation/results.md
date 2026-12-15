# Kết quả đánh giá SentinelNet

Tập test `examples/iot23/prepared/test.jsonl`. Mô hình `hgb` từ `artifacts/models/selected.joblib`.
Cấu hình luật `configs/rules.json`. Ngưỡng cố định từ `artifacts/thresholds.json`.

Đọc 4 dòng dữ liệu, chấm điểm 4 kết nối, tính metric trên 4 dòng và loại 0 dòng khỏi metric.

| Chế độ | Ngưỡng (≥) | TN | FP | FN | TP | Macro-F1 | Precision Malicious | Recall Malicious | FPR Benign | Benign | Malicious |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| rule-only | 1.0000000000000002 | 2 | 0 | 2 | 0 | 0.3333 | 0.0000 | 0.0000 | 0.0000 | 2 | 2 |
| ml-only | 0.999880110480675 | 2 | 0 | 0 | 2 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 2 | 2 |
| hybrid | 0.4999400552403375 | 2 | 0 | 0 | 2 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 2 | 2 |

Macro-F1 lấy trung bình F1 của hai lớp. Tỷ số có mẫu số bằng 0 được quy ước là 0.

## Thời gian xử lý PCAP

Một lần gọi detect trên `examples/pcap/day01-tcp-dns.pcap` mất **0.014924 giây** với nguồn log `sample`. Kết quả có 2 kết nối, 0 dòng log bị loại và 1 cảnh báo.

Phép đo gồm nạp artifact, lấy log, chuẩn hóa và chấm điểm hybrid. Nguồn `sample` dùng log đi kèm PCAP. Nguồn `zeek` chạy Zeek ngoại tuyến.
