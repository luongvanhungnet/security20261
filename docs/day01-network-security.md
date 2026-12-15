# Ngày 1 — Nền tảng mạng và bảo mật

## Đọc một khung mạng

| Lớp TCP/IP | Vai trò | Trường quan sát trong Wireshark |
| --- | --- | --- |
| Liên kết | Chuyển khung giữa các thiết bị trên cùng liên kết | Địa chỉ MAC nguồn và đích trong Ethernet II |
| Internet | Định địa chỉ và chuyển gói giữa các mạng | IP nguồn và đích trong IPv4 |
| Giao vận | Dùng cổng để chuyển dữ liệu đến ứng dụng. TCP thiết lập kết nối và theo dõi thứ tự bằng số sequence. UDP gửi datagram. | Cổng nguồn và đích, cờ TCP, sequence và acknowledgement |
| Ứng dụng | Trao đổi dữ liệu theo giao thức của ứng dụng | Tên truy vấn DNS, mã giao dịch và bản ghi trả lời |

Một luồng giao vận được phân biệt bằng giao thức, IP nguồn, IP đích, cổng nguồn và cổng đích. Bắt tay TCP thường gồm ba bước SYN, SYN-ACK và ACK. Trong bài này, máy khách truy vấn DNS qua UDP trước khi mở kết nối TCP đến IP vừa nhận. [Đặc tả TCP](https://www.rfc-editor.org/rfc/rfc9293.html#name-establishing-a-connection)

## CIA, IDS và IPS

| Mục tiêu | Ý nghĩa | Ví dụ |
| --- | --- | --- |
| Bí mật (*Confidentiality*) | Dữ liệu chỉ được tiết lộ cho bên có quyền | Mã hóa nội dung trao đổi bằng TLS |
| Toàn vẹn (*Integrity*) | Dữ liệu được bảo vệ trước sửa đổi hoặc hủy trái phép | Kiểm tra chữ ký số của bản cập nhật |
| Sẵn sàng (*Availability*) | Người dùng có quyền truy cập được dịch vụ khi cần | Duy trì máy chủ dự phòng khi máy chủ chính ngừng hoạt động |

IDS quan sát và cảnh báo về hoạt động đáng ngờ. IPS còn có thể can thiệp, chẳng hạn loại bỏ gói theo chính sách khi được triển khai trên đường truyền. SentinelNet được thiết kế để đọc dữ liệu mạng và tạo cảnh báo. [NIST về CIA](https://csrc.nist.gov/glossary/term/security), [NIST SP 800-94](https://csrc.nist.gov/pubs/sp/800/94/final)

## Thực hành Wireshark

Mở [PCAP mẫu](../examples/pcap/day01-tcp-dns.pcap) trong Wireshark qua **File → Open**. File gồm 8 khung tổng hợp. Dán `dns` vào ô display filter để xem khung 1–2. Dùng `tcp && frame.number >= 3 && frame.number <= 5` để xem bắt tay. Mở phần chi tiết của từng khung và đối chiếu với bảng. [Hướng dẫn bộ lọc Wireshark](https://www.wireshark.org/docs/man-pages/wireshark-filter.html)

| Khung | Giao thức | Nguồn → đích | Bằng chứng |
| --- | --- | --- | --- |
| 1 | DNS/UDP | `192.0.2.10:53000 → 192.0.2.53:53` | Truy vấn bản ghi A của `sensor.example`, mã giao dịch `0x1234`, cờ response tắt |
| 2 | DNS/UDP | `192.0.2.53:53 → 192.0.2.10:53000` | Cùng mã `0x1234`, cờ response bật, bản ghi A trả về `192.0.2.20` |
| 3 | TCP | `192.0.2.10:49152 → 192.0.2.20:8080` | SYN, mã cờ `0x0002` |
| 4 | TCP | `192.0.2.20:8080 → 192.0.2.10:49152` | SYN-ACK, mã cờ `0x0012` |
| 5 | TCP | `192.0.2.10:49152 → 192.0.2.20:8080` | ACK, mã cờ `0x0010`, hoàn tất bắt tay |
| 6–8 | TCP | Hai đầu TCP ở trên | FIN-ACK, FIN-ACK, ACK để đóng kết nối |

Địa chỉ máy chủ trong câu trả lời DNS ở khung 2 trùng địa chỉ đích của gói SYN ở khung 3. Cặp IP và cổng giữ nguyên qua ba bước bắt tay, với chiều đảo lại ở khung 4.

### Kiểm tra bằng TShark

Lệnh sau đọc PCAP cục bộ và in số khung cùng các trường đã dùng để lập bảng. Chạy từ thư mục gốc dự án.

```bash
tshark -r examples/pcap/day01-tcp-dns.pcap -Y 'dns || tcp' -T fields \
  -e frame.number -e ip.src -e ip.dst -e tcp.flags \
  -e dns.id -e dns.flags.response -e dns.qry.name -e dns.a
```

### Tạo lại PCAP

PCAP đi kèm có thể mở trực tiếp. Để tạo lại từ mã nguồn, dùng Python với Scapy 2.7.0 trong môi trường ảo.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install scapy==2.7.0
python scripts/generate_day01_pcap.py
```

Script ghi các khung tổng hợp trực tiếp vào tệp, với địa chỉ mẫu, dữ liệu và timestamp cố định.
