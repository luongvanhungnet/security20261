# SentinelNet — IDS ngoại tuyến với Zeek và Machine Learning

## 1. Bài toán

- Đọc PCAP và dự đoán nhãn Benign hoặc Malicious cho từng kết nối.
- Hiển thị điểm luật, xác suất ML, điểm hybrid và bằng chứng khớp luật trong Streamlit.
- So sánh ba chế độ trên cùng tập test, dùng ngưỡng đã cố định từ validation.

## 2. Pipeline

```mermaid
flowchart LR
    P["PCAP cục bộ"] --> Z["Zeek ngoại tuyến"]
    Z --> C["conn.log"]
    S["Log đi kèm PCAP mẫu khi thiếu Zeek"] --> C
    C --> N["Chuẩn hóa kết nối"]
    T["Test JSONL đã chuẩn bị"] --> R
    T --> M
    N --> R["Luật theo capture, timestamp và UID"]
    N --> M["Tiền xử lý và HGB đã huấn luyện"]
    R --> H["Hybrid · 0,5 × luật + 0,5 × ML"]
    M --> H
    R --> E["Đánh giá test theo 3 ngưỡng cố định"]
    M --> E
    H --> E
    H --> D["Ngưỡng hybrid và cảnh báo Streamlit"]
```

## 3. Thiết kế thực nghiệm

- Sáu capture tổng hợp, chia theo capture thành 16 kết nối train, 4 validation và 4 test.
- Đánh giá cả ba chế độ trên cùng 2 Benign và 2 Malicious. Loại 0 dòng khỏi metric.
- Điểm luật bằng 0 vì capture test chỉ có 4 kết nối, dưới mức tối thiểu 10 của cửa sổ luật.

## 4. Kết quả và giới hạn

| Chế độ | TN | FP | FN | TP | Macro-F1 | Precision Malicious | Recall Malicious | FPR Benign |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rule-only | 2 | 0 | 2 | 0 | 0,3333 | 0,0000 | 0,0000 | 0,0000 |
| ML-only | 2 | 0 | 0 | 2 | 1,0000 | 1,0000 | 1,0000 | 0,0000 |
| Hybrid | 2 | 0 | 0 | 2 | 1,0000 | 1,0000 | 1,0000 | 0,0000 |

Hybrid hòa ML-only và bắt thêm hai mẫu Malicious so với rule-only. Kết quả chỉ phản ánh mẫu test tổng hợp nhỏ. Chưa có dữ liệu thật hoặc phép đo thời gian thực. Một lần xử lý PCAP 654 byte mất khoảng 14,9 ms với log mẫu đi kèm. [Báo cáo Ngày 7](day07-report.md).

## 5. Kịch bản demo

1. Tại thư mục gốc, trích xuất log và mở báo cáo chuẩn hóa. Chỉ ra giá trị `log_source`, hai kết nối TCP/DNS và số dòng bị loại.

   ```bash
   demo_dir="$(mktemp -d)"
   .venv/bin/python -m sentinelnet run examples/pcap/day01-tcp-dns.pcap \
     --output-dir "$demo_dir/zeek"
   cat "$demo_dir/zeek/normalization-report.json"
   ```

2. Chạy đánh giá bằng mô hình và ngưỡng đã bàn giao. Mở bảng và đối chiếu hai FN của rule-only với hai TP của hybrid và ML-only.

   ```bash
   .venv/bin/python -m sentinelnet evaluate examples/iot23/prepared/test.jsonl \
     --output-dir "$demo_dir/evaluation"
   cat "$demo_dir/evaluation/results.md"
   ```

3. Chạy detect trên PCAP mẫu, rồi mở URL Streamlit hiển thị trong terminal.

   ```bash
   .venv/bin/python -m sentinelnet detect examples/pcap/day01-tcp-dns.pcap
   .venv/bin/python -m streamlit run app/streamlit_app.py
   ```

4. Trong Streamlit, chọn **PCAP mẫu** → **day01-tcp-dns.pcap** → **Phân tích PCAP**. Với `log_source=sample`, kết quả dự kiến là **2 kết nối, 1 cảnh báo**.
5. Chọn **Điểm hybrid** và đặt khoảng lọc **0,49 đến 1,00**. Mở cảnh báo TCP `CDay01Tcp` ở phần **Bằng chứng cảnh báo**. Chỉ ra điểm luật bằng 0, xác suất ML xấp xỉ 0,99988 và điểm hybrid vừa chạm ngưỡng. Giải thích rằng đây là kết nối TCP minh họa được mô hình gắn cờ.
