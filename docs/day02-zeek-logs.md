# Ngày 2 — Zeek và chuẩn hóa log

## Từ PCAP đến bản ghi kết nối

Zeek đọc gói tin từ PCAP bằng chế độ ngoại tuyến `-r`. Zeek theo dõi từng luồng, xác định hai đầu giao tiếp và chuyển dữ liệu đến bộ phân tích giao thức phù hợp. Hệ thống logging ghi thông tin ở hai mức. `conn.log` tóm tắt từng kết nối TCP hoặc luồng UDP, còn `dns.log` ghi từng giao dịch DNS mà bộ phân tích nhận diện được. Hai log dùng chung `uid` cho các bản ghi thuộc cùng một kết nối. [Chạy Zeek ngoại tuyến](https://docs.zeek.org/en/current/quickstart.html), [conn.log](https://docs.zeek.org/en/current/reference/logs/conn.html), [dns.log](https://docs.zeek.org/en/current/reference/logs/dns.html)

[Cấu hình JSON của dự án](../zeek/json-logs.zeek) nạp chính sách `policy/tuning/json-logs` của Zeek. Chính sách này ghi mỗi bản ghi thành một đối tượng JSON trên một dòng. SentinelNet đọc `conn.log`, kiểm tra giá trị và ghi mỗi kết nối hợp lệ vào `connections.jsonl`. [Định dạng log của Zeek](https://docs.zeek.org/en/current/tutorial/logs.html)

## Chạy từ PCAP mẫu

Chạy từ thư mục gốc dự án với Python 3.11 trở lên.

```bash
python3 -m sentinelnet run examples/pcap/day01-tcp-dns.pcap --output-dir out/day02
```

CLI chạy Zeek thật nếu có `zeek` trong `PATH`. Khi thiếu binary, CLI kiểm tra SHA-256 của PCAP và dùng [log JSON mẫu](../examples/zeek/day01-tcp-dns/) được đối chiếu với nội dung PCAP Ngày 1. Các UID trong log mẫu được đặt cố định. PCAP khác cần binary Zeek. Thư mục đầu ra dành riêng cho một capture và có thể dùng lại khi chạy lại lệnh.

| Tệp đầu ra | Nội dung |
| --- | --- |
| `conn.log` | Log kết nối theo schema Zeek |
| `dns.log` | Log giao dịch DNS theo schema Zeek. Tệp rỗng nếu Zeek không ghi giao dịch nào. |
| `connections.jsonl` | Các kết nối hợp lệ theo schema SentinelNet |
| `normalization-report.json` | `capture_id`, nguồn log (`zeek` hoặc `sample`), số dòng hợp lệ, số dòng bị loại và số lượng theo từng lý do |

Với bộ log mẫu, báo cáo ghi `log_source=sample`, `accepted=2`, `rejected=0`. Dùng `--capture-id` để đặt ID riêng. Mặc định, CLI lấy tên PCAP bỏ phần mở rộng.

### Chuẩn hóa một log có sẵn

Lệnh `normalize` tự nhận định dạng JSON Lines hoặc TSV của Zeek có dòng `#fields`. Với TSV, thứ tự cột được đọc từ header. Thay đường dẫn đầu vào bằng log TSV để chạy cùng lệnh. Báo cáo được in ra stdout dưới dạng JSON.

```bash
python3 -m sentinelnet normalize out/day02/conn.log \
  --capture-id day01-tcp-dns --output out/day02/normalized-again.jsonl
```

| Kiểu dữ liệu | Trường |
| --- | --- |
| Chuỗi bắt buộc | `capture_id`, `uid`, `orig_h`, `resp_h`, `proto` |
| Số nguyên bắt buộc | `orig_p`, `resp_p` |
| Số thực bắt buộc | `ts` theo giây Unix |
| Chuỗi hoặc `null` | `service`, `conn_state` |
| Số thực hoặc `null` | `duration` theo giây |
| Số nguyên hoặc `null` | `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts` |

Các giá trị tùy chọn bị bỏ trống trong JSON hoặc có dấu chưa đặt trong TSV (mặc định là `-`) trở thành `null`. Giá trị đo bằng 0 được giữ nguyên. Dòng trống và metadata TSV không được tính vào báo cáo. Mỗi dòng bị loại được đếm một lần theo lỗi đầu tiên, ví dụ `invalid_json`, `tsv_column_count`, `missing_field:uid` hoặc `invalid_field:id.resp_p`.

## Đối chiếu với Wireshark Ngày 1

Mở cùng [PCAP mẫu](../examples/pcap/day01-tcp-dns.pcap) và dùng số khung hoặc bộ lọc trong [bài Ngày 1](day01-network-security.md). Trong log mẫu, `CDay01Dns` nối dòng UDP trong `conn.log` với giao dịch trong `dns.log`. Khi chạy Zeek thật, đối chiếu bằng IP, cổng và thời điểm gói đầu tiên, rồi dùng UID do lần chạy đó tạo để nối hai log.

| Wireshark | Bản ghi Zeek tương ứng | Cách đối chiếu |
| --- | --- | --- |
| Khung 1–2, DNS qua UDP | `conn.log` có `proto=udp`, `service=dns`, `duration=0.125` | Nguồn `192.0.2.10:53000`, đích `192.0.2.53:53`. Mỗi chiều một gói. Payload UDP dài 32 và 62 byte. |
| Khung 1–2, query và response | `dns.log` có `query=sensor.example`, `qtype_name=A`, `trans_id=4660`, `answers=["192.0.2.20"]` | Mã giao dịch `0x1234` bằng 4660 ở hệ thập phân. IP trong câu trả lời là đích của SYN ở khung 3. |
| Khung 3–8, bắt tay và đóng TCP | `conn.log` có `proto=tcp`, `ts=1700000000.25`, `conn_state=SF` | Nguồn `192.0.2.10:49152`, đích `192.0.2.20:8080`. Sáu gói chia 4 gói chiều nguồn và 2 gói chiều đích, với 0 byte payload ở cả hai chiều. |

Trường `ts` lấy thời điểm gói đầu tiên của kết nối. `orig_bytes` và `resp_bytes` đo payload. Với TCP, `duration` có thể bỏ qua ACK cuối của quá trình đóng kết nối. Trong log mẫu, 0,5 giây là khoảng từ SYN ở khung 3 đến FIN-ACK ở khung 7. [Schema Conn::Info](https://docs.zeek.org/en/current/scripts/base/protocols/conn/main.zeek.html)

## Kiểm thử

```bash
python3 -m unittest discover -s tests -v
```
