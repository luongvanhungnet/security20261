# Kiến trúc tổng thể SentinelNet

SentinelNet là hệ thống phát hiện xâm nhập ngoại tuyến. Hệ thống phân tích tệp PCAP, chấm điểm từng kết nối và hiển thị cảnh báo kèm bằng chứng.

## Phân tích PCAP

```mermaid
flowchart TD
    A["PCAP qua CLI hoặc Streamlit"] --> B["Zeek và chuẩn hóa conn.log"]
    B --> C["Chấm điểm bằng luật và mô hình ML"]
    C --> D["Tính điểm hybrid và áp ngưỡng"]
    D --> E["Kết quả và bằng chứng cảnh báo"]
```

CLI và Streamlit dùng chung pipeline phát hiện. Pipeline đọc cấu hình luật từ [rules.json](../configs/rules.json), mô hình từ [selected.joblib](../artifacts/models/selected.joblib) và ngưỡng từ [thresholds.json](../artifacts/thresholds.json). Điểm hybrid là trung bình của điểm luật và xác suất `Malicious` do mô hình dự đoán.

## Huấn luyện và đánh giá

```mermaid
flowchart TD
    A["IoT-23"] --> B["Chia train, validation và test theo capture"]
    B --> C["Train và validation · chọn Random Forest hoặc HGB"]
    C --> D["Validation · chọn ngưỡng"]
    D --> E["Test · đánh giá với ngưỡng cố định"]
```

Tập validation dùng để chọn ngưỡng cho ba phương thức chấm điểm gồm luật, ML và hybrid. Tập test dùng để so sánh ba phương thức với các ngưỡng đã cố định. Xem [quy trình tái lập](../README.md#tái-lập-toàn-bộ-quy-trình) để chạy từng bước.
