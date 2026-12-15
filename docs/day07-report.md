# Ngày 7 — Thực nghiệm và bàn giao SentinelNet

## Phương pháp

Thực nghiệm so sánh rule-only, ML-only và hybrid trên cùng bốn kết nối từ capture `sample-05`. Manifest với seed 42 giữ riêng bốn capture train (16 kết nối), một capture validation (4 kết nối) và một capture test (4 kết nối). HGB và Random Forest hòa trên validation theo các tiêu chí đã định. HGB được chọn theo thứ tự tên mô hình và được nạp từ `selected.joblib`. [Manifest chia tập](../examples/iot23/prepared/split-manifest.json), [kết quả validation và thông tin mô hình](../artifacts/models/validation.json).

Rule-only dùng tỷ lệ luật khớp. ML-only dùng xác suất lớp Malicious từ HGB. Hybrid lấy `0.5 × điểm luật + 0.5 × xác suất Malicious`. Mỗi chế độ dự đoán Malicious khi điểm lớn hơn hoặc bằng ngưỡng riêng đã cố định trên validation. Thực nghiệm đọc nguyên ngưỡng đã lưu. [Cấu hình luật](../configs/rules.json), [artifact ngưỡng](../artifacts/thresholds.json).

Với mỗi capture, cửa sổ luật chạy theo timestamp rồi UID. Khi trùng cả hai, thứ tự dòng được giữ nguyên. Kết nối có schema đọc được vẫn đi vào cửa sổ luật dù thiếu hoặc sai nhãn. Metric của cả ba chế độ dùng đúng các dòng có kết nối hợp lệ và nhãn nguyên `0` (Benign) hoặc `1` (Malicious). Dòng trống được bỏ qua. Dòng dữ liệu bị loại khỏi metric được đếm một lần theo lỗi đầu tiên.

## Kết quả test

Đọc và chấm điểm 4 kết nối. Cả 4 dòng đều được dùng để tính metric, gồm 2 Benign và 2 Malicious. **Số dòng bị loại bằng 0.**

| Chế độ | Ngưỡng (≥) | TN | FP | FN | TP | Macro-F1 | Precision Malicious | Recall Malicious | FPR Benign | Benign | Malicious |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rule-only | 1.0000000000000002 | 2 | 0 | 2 | 0 | 0,3333 | 0,0000 | 0,0000 | 0,0000 | 2 | 2 |
| ML-only | 0.999880110480675 | 2 | 0 | 0 | 2 | 1,0000 | 1,0000 | 1,0000 | 0,0000 | 2 | 2 |
| Hybrid | 0.4999400552403375 | 2 | 0 | 0 | 2 | 1,0000 | 1,0000 | 1,0000 | 0,0000 | 2 | 2 |

Malicious là lớp dương. FPR Benign bằng `FP / (TN + FP)`. Macro-F1 là trung bình F1 của hai lớp. Tỷ số có mẫu số bằng 0 được ghi là 0, chẳng hạn precision của rule-only khi chế độ này không phát cảnh báo. [Kết quả JSON](../artifacts/evaluation/results.json), [bảng Markdown được tạo bởi CLI](../artifacts/evaluation/results.md).

## Phân tích và kết luận

Hybrid giữ nguyên chất lượng của ML-only trên test. Cả hai dự đoán đúng bốn kết nối, bắt được hai mẫu Malicious và có macro-F1 bằng 1,0000. So với rule-only, hybrid tăng macro-F1 thêm 0,6667 và giảm số mẫu Malicious bỏ sót từ hai xuống không.

Luật cần tối thiểu 10 kết nối từ cùng IP nguồn trong cửa sổ 60 giây. Capture test chỉ có bốn kết nối nên điểm luật bằng 0 cho mọi dòng. Ngưỡng rule-only đã chọn trên validation cũng cao hơn điểm luật tối đa là 1, khiến chế độ này dự đoán tất cả là Benign. Với điểm luật bằng 0, điểm hybrid đúng bằng một nửa xác suất ML. Ngưỡng hybrid cũng bằng một nửa ngưỡng ML-only, nên hai chế độ cho cùng nhãn. Thực nghiệm này chưa cho thấy giá trị bổ sung của luật khi kết hợp với ML.

## Phạm vi và giới hạn

- Dữ liệu bàn giao gồm sáu capture tổng hợp theo định dạng IoT-23. Test gồm một capture với hai mẫu mỗi lớp. Mỗi lỗi mới trên lớp Malicious làm recall thay đổi 50 điểm phần trăm. Mỗi cảnh báo sai mới trên lớp Benign làm FPR thay đổi 50 điểm phần trăm.
- Chưa có đánh giá bằng lưu lượng mạng thật. Kết quả tuyệt đối trên bốn dòng test chưa đủ để ước lượng khả năng tổng quát hóa, tỷ lệ cảnh báo sai ngoài thực tế hoặc lợi ích của luật trên capture đủ dài.
- Phạm vi là phân tích PCAP ngoại tuyến ở cấp kết nối và hiển thị cảnh báo. Thực nghiệm chưa đo phát hiện thời gian thực, thông lượng ở tải lớn hoặc khả năng chặn lưu lượng.

## Thời gian xử lý PCAP mẫu

Một lần gọi `detect` trong lệnh đánh giá với `day01-tcp-dns.pcap` (654 byte) mất **0,014924 giây (14,924 ms)** bằng đồng hồ wall-clock. Khoảng đo gồm nạp mô hình, ngưỡng và cấu hình luật, lấy log, chuẩn hóa và chấm điểm hybrid. Khởi động Python, ghi báo cáo và hiển thị Streamlit nằm ngoài khoảng đo.

Máy chạy thiếu Zeek. Nguồn `sample` xác thực PCAP rồi dùng log đi kèm, vì vậy số đo đại diện cho đường chạy demo này. Thời gian Zeek đọc và phân tích PCAP chưa được đo. Log cho hai kết nối hợp lệ, không loại dòng, và mô hình gắn một cảnh báo cho kết nối TCP của kịch bản Ngày 1. Đây là cảnh báo trên kết nối minh họa, không phải ca tấn công được xác nhận. [PCAP Ngày 1](../examples/pcap/day01-tcp-dns.pcap), [phép đo trong JSON](../artifacts/evaluation/results.json).

## Tái lập

Chạy từ thư mục gốc với artifact đã bàn giao. Lệnh ghi lại bảng test và thời gian đo của lần chạy mới.

```bash
.venv/bin/python -m sentinelnet evaluate examples/iot23/prepared/test.jsonl \
  --artifact artifacts/models/selected.joblib --thresholds artifacts/thresholds.json \
  --config configs/rules.json --pcap examples/pcap/day01-tcp-dns.pcap \
  --output-dir artifacts/evaluation
.venv/bin/python -m unittest discover -s tests -v
```

Xem toàn bộ quy trình từ trích xuất log đến Streamlit và kịch bản thuyết trình. [README](../README.md), [slide demo](slides.md).
