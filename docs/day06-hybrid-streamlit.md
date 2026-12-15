# Ngày 6 — Hybrid detection và Streamlit

## Chấm điểm và cố định ngưỡng

SentinelNet chấm luật theo cửa sổ 60 giây cho từng IP nguồn trong từng capture. Mô hình HGB đã chọn ở Ngày 5 dùng pipeline tiền xử lý đã fit trên tập train để tính xác suất lớp `Malicious`. Điểm kết hợp là `0.5 * rule_score + 0.5 * ml_probability`.

Chạy từ thư mục gốc dự án để tạo [artifact ngưỡng](../artifacts/thresholds.json) từ tập validation.

```bash
.venv/bin/python -m sentinelnet select-thresholds examples/iot23/prepared/validation.jsonl
```

Với mỗi chế độ, lệnh xét tất cả điểm phân biệt trên validation và một ngưỡng ngay trên 1 để biểu diễn phương án không phát cảnh báo. Kết nối có điểm lớn hơn hoặc bằng ngưỡng nhận nhãn `1` (`Malicious`). Các kết nối còn lại nhận nhãn `0` (`Benign`). Khi chọn ngưỡng, ưu tiên macro-F1 cao, rồi FPR thấp, recall của lớp Malicious cao và cuối cùng là ngưỡng cao hơn. Artifact lưu cả ngưỡng và các chỉ số validation.

| Chế độ | Ngưỡng | Macro-F1 | Recall Malicious | FPR |
| --- | ---: | ---: | ---: | ---: |
| Rule-only | 1.0000000000000002 | 0.3333 | 0.0 | 0.0 |
| ML-only | 0.999880110480675 | 1.0 | 1.0 | 0.0 |
| Hybrid | 0.4999400552403375 | 1.0 | 1.0 | 0.0 |

Tập validation mẫu có hai kết nối Benign và hai kết nối Malicious. Điểm luật đều bằng 0 do cửa sổ chưa đủ số mẫu tối thiểu. Kết quả trên bốn mẫu chỉ dùng để kiểm tra quy trình. Dùng lại cả ba ngưỡng đã lưu cùng mô hình và cấu hình luật tương ứng khi đánh giá trên test ở Ngày 7.

## Chạy PCAP từ CLI

```bash
.venv/bin/python -m sentinelnet detect examples/pcap/day01-tcp-dns.pcap
```

Luồng xử lý đi từ PCAP tới `conn.log`, chuẩn hóa, chấm luật, suy luận ML và phân loại hybrid theo ngưỡng đã lưu. Khi có Zeek trong `PATH`, lệnh chạy Zeek trên PCAP. Khi thiếu Zeek, lệnh nhận đúng nội dung PCAP mẫu theo SHA-256 và dùng log đi kèm. Các PCAP khác cần Zeek.

CLI in mỗi kết nối dưới dạng một dòng JSON với `capture_id`, `uid`, `rule_score`, `ml_probability`, `hybrid_score`, `predicted_label` và `matched_rules`. Mỗi luật khớp lưu `rule_id`, `value` và `threshold`. Nguồn log và thống kê dòng hợp lệ hoặc bị loại được in ra stderr. Thiếu `conn.log`, thiếu mô hình, thiếu ngưỡng hoặc log có toàn bộ dòng sai schema làm lệnh báo lỗi. Nếu log có cả dòng hợp lệ và dòng lỗi, pipeline vẫn chấm các dòng hợp lệ và ghi lý do loại dòng lỗi.

Tùy chọn `--artifact` và `--config` áp dụng cho cả hai lệnh. Dùng `--output` để lưu ngưỡng ở vị trí riêng và `--thresholds` để nạp tệp đó khi chạy `detect`.

### Kết quả dự kiến với log đi kèm PCAP mẫu

| UID | Điểm luật | Xác suất ML | Điểm hybrid | Nhãn |
| --- | ---: | ---: | ---: | --- |
| `CDay01Dns` | 0 | 0.000119889519325 | 0.0000599447596625 | Benign |
| `CDay01Tcp` | 0 | 0.999880110480675 | 0.4999400552403375 | Malicious |

Tổng cộng có hai kết nối và một cảnh báo. TCP trong PCAP mẫu là lưu lượng demo thông thường, nên cảnh báo này là dương tính giả. Điểm hybrid của nó đúng bằng ngưỡng và danh sách luật khớp rỗng. Khi chạy Zeek trực tiếp, UID do Zeek sinh có thể thay đổi. Có thể đối chiếu bằng giao thức, địa chỉ và cổng hai đầu.

## Chạy Streamlit

```bash
.venv/bin/python -m streamlit run app/streamlit_app.py
```

Chọn `day01-tcp-dns.pcap`, nhập đường dẫn cục bộ hoặc tải PCAP lên, rồi bấm **Phân tích PCAP**. Tổng số kết nối và số cảnh báo tính trên toàn capture. Chọn điểm luật, xác suất ML hoặc điểm hybrid và kéo thanh khoảng điểm để lọc bảng. Trong **Bằng chứng cảnh báo**, chọn một kết nối để xem giá trị đo và ngưỡng của các luật khớp cùng thông tin kết nối đã chuẩn hóa.

## Kiểm thử

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Bộ kiểm thử Ngày 6 xác nhận công thức điểm, thứ tự chấm luật, ngưỡng sinh từ validation, kết quả CLI trên PCAP mẫu, các lỗi đầu vào và thao tác lọc hoặc xem bằng chứng trong Streamlit AppTest.
