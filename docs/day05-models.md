# Ngày 5 — Random Forest và HistGradientBoosting

## Huấn luyện và tái lập

```bash
output_dir="$(mktemp -d)/models"
.venv/bin/python -m sentinelnet train examples/iot23/prepared --output-dir "$output_dir" --seed 42
cat "$output_dir/validation.json"
```

`train` dùng train và validation từ `split-manifest.json` của Ngày 4. Mẫu có 16 kết nối train từ 4 capture và 4 kết nối validation từ 1 capture riêng. Dữ liệu test được giữ cho các ngày đánh giá sau. Seed mô hình mặc định là `42`. Seed và cách chia capture từ Ngày 4 được giữ trong manifest.

Lệnh fit một bộ tiền xử lý bằng `build_preprocessor()` của Ngày 4 trên train rồi dùng chung bộ đã fit cho hai mô hình. Chín feature đầu vào là `proto`, `service`, `resp_p`, `duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts` và `conn_state`. Pipeline xử lý giá trị thiếu, mã hóa one-hot các cột phân loại và xuất ma trận dense.

RF dùng 100 cây. HGB dùng 100 vòng boosting, `min_samples_leaf=2` để có thể tách nút với tập train nhỏ, và tắt early stopping. Báo cáo lưu toàn bộ tham số thực tế từ `get_params()` và phiên bản môi trường. Lần chạy mẫu dùng Python 3.14.4, NumPy 2.5.5, pandas 3.1.2, scikit-learn 1.10.0 và joblib 1.6.0.

## So sánh trên validation

Macro-F1 lấy trung bình F1 của hai lớp. Precision và recall tính cho Malicious (`1`) theo công thức `TP/(TP+FP)` và `TP/(TP+FN)`. Precision được ghi là 0 nếu mô hình không dự đoán dòng nào thuộc lớp Malicious. FPR đo tỷ lệ dự đoán nhầm trên lớp Benign (`0`) theo công thức `FP/(FP+TN)`. Các chỉ số dùng nhãn từ `predict` của từng mô hình.

| Mô hình | Macro-F1 | Precision Malicious | Recall Malicious | FPR | TN | FP | FN | TP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Random Forest | 1,00 | 1,00 | 1,00 | 0,00 | 2 | 0 | 0 | 2 |
| HistGradientBoosting | 1,00 | 1,00 | 1,00 | 0,00 | 2 | 0 | 0 | 2 |

Lệnh chọn theo thứ tự macro-F1 cao hơn, FPR thấp hơn, recall Malicious cao hơn, rồi ID mô hình theo thứ tự chữ cái. Hai mô hình hòa ở cả ba chỉ số xếp hạng, nên `hgb` được chọn. Bốn mẫu validation tổng hợp chỉ đủ để kiểm tra quy trình. Cần đánh giá trên nhiều capture thật để ước lượng chất lượng phát hiện.

## Artifact và suy luận

Chọn thư mục kết quả mới hoặc rỗng khi huấn luyện. Artifacts tạo từ dataset mẫu đã có trong [artifacts/models](../artifacts/models/).

| Tệp | Nội dung |
| --- | --- |
| `rf.joblib` | Pipeline Random Forest đã fit |
| `hgb.joblib` | Pipeline HistGradientBoosting đã fit |
| `selected.joblib` | Bản sao pipeline được chọn, dùng đường dẫn cố định cho Ngày 6 |
| `validation.json` | Bảng so sánh, lý do chọn, manifest, schema, seed, tham số và phiên bản |

Mỗi tệp joblib chứa pipeline đã fit, schema đầu vào và metadata huấn luyện. Dùng cùng phiên bản thư viện được ghi trong metadata để nạp lại. Chỉ nạp tệp joblib từ nguồn tin cậy.

```bash
.venv/bin/python -m sentinelnet predict examples/zeek/day01-tcp-dns/conn.log \
  --artifact artifacts/models/selected.joblib --capture-id day01-tcp-dns
```

Lệnh nhận trực tiếp log Zeek JSON Lines hoặc TSV, xuất dự đoán JSON Lines theo thứ tự log và ghi thống kê chuẩn hóa vào stderr. Log mẫu có 2 dòng hợp lệ, 0 dòng lỗi.

| UID | Xác suất Malicious | Nhãn dự đoán |
| --- | ---: | --- |
| `CDay01Dns` | 0,000120 | Benign |
| `CDay01Tcp` | 0,999880 | Malicious |

Kết nối TCP trong PCAP Ngày 1 được tạo để minh họa bắt tay TCP. Điểm cao của kết nối này cho thấy giới hạn của mô hình huấn luyện từ fixture tổng hợp.

Trong Streamlit, có thể cache `load_artifact` bằng `st.cache_resource`. Nếu đã chuẩn hóa kết nối để chạy luật, truyền các đối tượng `Connection` vào `predict_connections` để dùng cùng dữ liệu và ghép kết quả qua `capture_id` và `uid`.

```python
from pathlib import Path

from sentinelnet.inference import predict_zeek_log
from sentinelnet.model_artifact import load_artifact

artifact = load_artifact(Path("artifacts/models/selected.joblib"))
log_path = Path("examples/zeek/day01-tcp-dns/conn.log")
with log_path.open(encoding="utf-8-sig", errors="surrogateescape") as log:
    result = predict_zeek_log(artifact, log, capture_id="day01-tcp-dns")

for prediction in result.predictions:
    print(prediction.uid, prediction.malicious_probability)
```
