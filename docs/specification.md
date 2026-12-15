# Đặc tả SentinelNet — IDS kết hợp Zeek và Machine Learning

Xây dựng demo IDS trong 7 ngày. Hệ thống phân tích PCAP ngoại tuyến, dùng luật và mô hình để chấm điểm từng kết nối, rồi hiển thị cảnh báo kèm bằng chứng trên Streamlit.

## Kế hoạch 7 ngày

| Ngày | Nội dung | Kết quả |
| --- | --- | --- |
| 1 | TCP/IP, CIA, IDS/IPS, Wireshark | Hiểu nguyên lý bảo mật mạng |
| 2 | Zeek architecture, scripting, PCAP | Hiểu và trích xuất Zeek logs |
| 3 | Phân tích hành vi tấn công, detection rules | Rule-based IDS |
| 4 | IoT-23, labeling, feature engineering, grouped split | Dataset huấn luyện |
| 5 | Train Random Forest và HGB | Binary classifier |
| 6 | Hybrid detection, đánh giá, Streamlit | Demo end-to-end |
| 7 | Thực nghiệm, viết báo cáo, slide | Hoàn thiện đề tài |

## Ngày 1 — Nền tảng mạng và bảo mật

- Ôn vai trò các lớp TCP/IP, địa chỉ IP, cổng, bắt tay TCP và truy vấn DNS.
- Giải thích ba mục tiêu bảo mật gồm tính bí mật, tính toàn vẹn và tính sẵn sàng. Nêu sự khác nhau giữa cảnh báo của IDS và can thiệp lưu lượng của IPS.
- Dùng Wireshark đọc PCAP mẫu. Xác định một kết nối TCP và một truy vấn DNS, ghi lại các trường dùng để nhận diện.
- **Kết quả cần có** · Ghi chú ngắn kèm ảnh hoặc số thứ tự gói tin minh họa hai trường hợp.

## Ngày 2 — Zeek và chuẩn hóa log

- Mô tả luồng PCAP → bộ phân tích giao thức của Zeek → log. Viết một Zeek script nhỏ hoặc cấu hình bật log JSON.
- Lưu `conn.log` làm đầu vào chính. Quan sát `dns.log` nếu PCAP có DNS để đối chiếu với Wireshark.
- Chuẩn hóa mỗi kết nối thành một bản ghi có mã capture, UID, thời điểm, IP/cổng hai đầu, giao thức, dịch vụ, duration, byte, packet và trạng thái kết nối. Ghi số dòng lỗi và lý do loại.
- **Kết quả cần có** · Một lệnh chạy lại được từ PCAP mẫu và một bản ghi Zeek đã đối chiếu với Wireshark.

## Ngày 3 — Phát hiện theo luật

- Đọc log có sẵn để mô tả ba tín hiệu gồm tần suất kết nối cao, nhiều cổng đích khác nhau và tỷ lệ kết nối thất bại cao.
- Tính tín hiệu theo IP nguồn trong cửa sổ 60 giây, xử lý theo timestamp kết nối trong từng capture và đặt lại trạng thái khi chuyển capture. Dùng UID hoặc số thứ tự dòng để cố định thứ tự khi trùng timestamp.
- Lưu ngưỡng, trạng thái được tính là thất bại và số mẫu tối thiểu trong một tệp cấu hình. Mỗi luật khớp trả về mã luật, giá trị đo và ngưỡng. Điểm luật là tỷ lệ luật khớp trên tổng số luật.
- **Kết quả cần có** · Rule engine chạy trên log Zeek. Mỗi luật có ít nhất một fixture khớp và một fixture không khớp, kèm kết quả dự kiến.

## Ngày 4 — IoT-23 và tập huấn luyện

- Dùng `conn.log.labeled` của IoT-23 v1. Ghi danh sách capture và số dòng theo nhãn. Ánh xạ `Benign` thành 0 và `Malicious` thành 1. Ghi số dòng có nhãn thiếu hoặc không hợp lệ. [Nguồn IoT-23](https://www.stratosphereips.org/datasets-iot23)
- Dùng protocol, service, cổng đích, duration, byte, packet và trạng thái kết nối làm feature. Loại IP, UID, thời điểm tuyệt đối, ID capture và trường nhãn khỏi đầu vào mô hình.
- Chia train, validation và test theo ID capture với seed cố định. Mỗi tập phải có cả hai lớp và các nhóm capture không được giao nhau. Giữ một manifest để dùng lại split.
- Mã hóa trường phân loại và xử lý giá trị thiếu bằng cùng pipeline ở train và demo. Fit bộ tiền xử lý trên train. Nếu cần giảm số dòng, chỉ lấy mẫu tập train và ghi quy tắc lấy mẫu.
- **Kết quả cần có** · Dataset có schema, manifest chia tập và bảng số kết nối theo lớp ở cả ba tập.

## Ngày 5 — Random Forest và HistGradientBoosting

- Huấn luyện hai bộ phân loại nhị phân Random Forest (RF) và HistGradientBoosting (HGB) trên cùng split và cùng bộ feature. Ghi seed, tham số và phiên bản thư viện.
- So sánh trên validation bằng macro-F1, precision, recall và tỷ lệ cảnh báo sai. Chọn một mô hình cho demo và ghi lý do lựa chọn.
- Lưu pipeline tiền xử lý cùng mô hình để nạp lại trong Streamlit. Kiểm tra dự đoán của artifact đã nạp bằng một mẫu log Zeek chưa qua tiền xử lý.
- **Kết quả cần có** · Hai mô hình đã huấn luyện, bảng so sánh validation và artifact của mô hình được chọn.

## Ngày 6 — Hybrid detection và Streamlit

- Chấm điểm mỗi kết nối theo công thức `hybrid = 0.5 × điểm luật + 0.5 × xác suất lớp Malicious`. Chọn ngưỡng riêng cho rule-only, ML-only và hybrid trên validation rồi cố định trước khi chạy test.
- Demo nhận PCAP mẫu cục bộ, trích xuất `conn.log`, chuẩn hóa dữ liệu, chạy luật và suy luận. Hiển thị tổng số kết nối, số cảnh báo, bảng lọc theo điểm và chi tiết bằng chứng của từng cảnh báo.
- Ghi mỗi kết quả gồm mã capture, UID, điểm luật, xác suất ML, điểm hybrid, nhãn dự đoán và danh sách luật khớp. Báo lỗi rõ khi thiếu log, thiếu mô hình hoặc schema không hợp lệ.
- **Kết quả cần có** · Chạy được demo PCAP → Zeek → luật + ML → Streamlit trên một mẫu có kết quả dự kiến.

## Ngày 7 — Thực nghiệm và bàn giao

- So sánh rule-only, ML-only và hybrid trên cùng các kết nối test. Tính điểm luật theo thứ tự đầy đủ của từng capture. Tính metric trên cùng các dòng có nhãn và ghi số dòng bị loại.
- Báo cáo confusion matrix, macro-F1, precision và recall của lớp Malicious, FPR trên lớp Benign và số mẫu theo lớp. Dùng kết quả test để kết luận hybrid cải thiện hay làm giảm chất lượng.
- Ghi giới hạn của dữ liệu, phạm vi phát hiện ngoại tuyến và thời gian xử lý PCAP mẫu. Chuẩn bị báo cáo, slide có hình pipeline và kịch bản demo.
- **Nghiệm thu** · README có lệnh trích xuất log, chuẩn bị dữ liệu, huấn luyện, đánh giá và chạy Streamlit. Bàn giao mã nguồn, manifest chia tập, artifact mô hình, bảng kết quả và slide.
