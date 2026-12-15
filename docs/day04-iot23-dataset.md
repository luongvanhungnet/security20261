# Ngày 4 — IoT-23 và tập huấn luyện

`prepare-data` tìm đệ quy các tệp `conn.log.labeled` của IoT-23 v1. Thư mục chứa log là `capture_id`. Với bố cục `<capture>/bro/conn.log.labeled` hoặc `<capture>/zeek/conn.log.labeled`, lệnh dùng tên thư mục `<capture>`. Mỗi ID phải duy nhất. [IoT-23 của Stratosphere Laboratory](https://www.stratosphereips.org/datasets-iot23).

Parser đọc header `#fields` và hỗ trợ cả các cột TSV riêng lẫn trường cuối gộp `tunnel_parents   label   detailed-label`. Nhãn `Benign` thành `0` và `Malicious` thành `1`. Nhãn trống, vắng hoặc trùng ký hiệu Zeek chỉ giá trị thiếu được tính vào `missing_labels`. Các nhãn khác được tính vào `invalid_labels`. Dòng có nhãn hợp lệ nhưng lỗi cấu trúc hoặc lỗi trường kết nối được ghi vào `other_rejections`. Mỗi dòng bị loại được tính vào một nhóm.

## Tái lập dữ liệu mẫu

```bash
.venv/bin/python scripts/generate_day04_iot23.py
output_dir="$(mktemp -d)/iot23"
.venv/bin/python -m sentinelnet prepare-data examples/iot23/captures --output-dir "$output_dir"
cat "$output_dir/class-counts.csv"
```

Thay `examples/iot23/captures` bằng thư mục chứa bản IoT-23 v1 đã giải nén để dùng dữ liệu thật. Chọn thư mục kết quả mới hoặc rỗng. Mẫu tổng hợp trong dự án có 6 capture, 2 dòng thiếu nhãn và 1 dòng nhãn sai.

| Tập | Capture | Benign (0) | Malicious (1) | Tổng |
| --- | ---: | ---: | ---: | ---: |
| Train | 4 | 8 | 8 | 16 |
| Validation | 1 | 2 | 2 | 4 |
| Test | 1 | 2 | 2 | 4 |

## Chia tập và lấy mẫu

Seed mặc định là `42`. Lệnh xáo trộn các ID capture đã sắp xếp, dành trước các capture đủ để mỗi tập có cả hai lớp, rồi phân bổ số capture còn lại theo tỷ trọng mục tiêu 60%/20%/20%. Tỷ lệ thực tế phụ thuộc các capture khả dụng. Capture có toàn dòng bị loại vẫn có báo cáo trong manifest. Lệnh báo lỗi nếu các capture có nhãn hợp lệ không đủ để tạo ba tập độc lập có cả hai lớp.

Tùy chọn `--max-train-per-class N` giữ tối đa `N` dòng mỗi lớp trên toàn bộ tập train, lấy mẫu đều không hoàn lại bằng seed đã chọn và giữ thứ tự ban đầu của các dòng được chọn. Validation và test giữ toàn bộ dòng hợp lệ. Lệnh đọc log theo dòng qua hai lượt. Lúc fit bộ tiền xử lý, tập train đã xuất được nạp vào bộ nhớ. Dùng giới hạn lấy mẫu khi cần giảm kích thước train.

| Tệp | Nội dung |
| --- | --- |
| `schema.json` | Schema feature, metadata và ánh xạ nhãn |
| `split-manifest.json` | ID, đường dẫn log tương đối, báo cáo từng capture, phân tập, seed, quy tắc lấy mẫu và số dòng trước/sau lấy mẫu |
| `train.jsonl`, `validation.jsonl`, `test.jsonl` | Bản ghi kết nối đã chuẩn hóa kèm nhãn nhị phân |
| `class-counts.csv` | Số kết nối theo lớp trong từng tập đã xuất |
| `preprocessor.joblib` | Bộ tiền xử lý đã fit trên train sau bước lấy mẫu |

Ngày 5–7 dùng lại các đường dẫn `splits.<tập>.file` và danh sách `splits.<tập>.capture_ids` trong manifest. Để tính luật theo toàn bộ dòng thời gian capture ở Ngày 7, lấy đường dẫn log gốc từ `captures.<capture_id>.source`, tính điểm theo capture rồi ghép với các kết nối test có nhãn bằng `capture_id` và `uid`.

## Đầu vào mô hình và demo

Feature matrix lấy đúng 9 cột theo thứ tự `proto`, `service`, `resp_p`, `duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`, `conn_state`. `orig_h`, `resp_h`, `orig_p`, `uid`, `ts` và `capture_id` phục vụ đối chiếu và tính luật. Bộ chọn feature loại các trường này cùng mọi cột nhãn khỏi đầu vào mô hình.

Pipeline điền số thiếu bằng median của train hoặc `0` nếu toàn cột thiếu. Ba trường phân loại `proto`, `service` và `conn_state` dùng giá trị `(missing)` cho ô trống và mã hóa one-hot. Các giá trị phân loại mới được mã hóa thành vector 0 trong nhóm cột tương ứng. Kết quả là ma trận dense dùng chung cho Random Forest và HistGradientBoosting.

```python
from dataclasses import asdict
from pathlib import Path

import joblib
import pandas as pd

from sentinelnet.zeek_log import normalize_log

dataset = Path("examples/iot23/prepared")
preprocessor = joblib.load(dataset / "preprocessor.joblib")
train = pd.read_json(dataset / "train.jsonl", lines=True, dtype=False)
X_train, y_train = preprocessor.transform(train), train["label"]

connections = []
with Path("examples/zeek/day01-tcp-dns/conn.log").open(encoding="utf-8") as log:
    normalize_log(log, "day01-tcp-dns", connections.append)
X_demo = preprocessor.transform(pd.DataFrame(asdict(row) for row in connections))
```
