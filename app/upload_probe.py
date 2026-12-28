"""Receive bounded test uploads and report their size without storing content."""

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer


MAX_BYTES = 2 * 1024 * 1024
PAGE = """<!doctype html>
<html lang="vi">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelNet · Tải tệp thử</title>
<style>
body { max-width: 38rem; margin: 3rem auto; padding: 0 1rem; font: 1rem/1.5 system-ui; }
button { padding: .4rem .8rem; }
</style>
<h1>Tải tệp thử cho Zeek</h1>
<form id="upload">
  <p><label>Tệp thử, tối đa 2 MiB <input type="file" id="file" required></label></p>
  <button>Gửi tệp</button>
</form>
<p id="status" role="status"></p>
<script>
const form = document.querySelector('form');
const button = form.querySelector('button');
const status = document.querySelector('#status');
form.addEventListener('submit', async event => {
  event.preventDefault();
  const file = document.querySelector('#file').files[0];
  if (!file.size || file.size > 2 * 1024 * 1024) {
    status.textContent = 'Chọn tệp có kích thước từ 1 byte đến 2 MiB.';
    return;
  }
  button.disabled = true;
  status.textContent = 'Đang gửi…';
  try {
    const response = await fetch('/upload', {method: 'POST', body: file});
    status.textContent = await response.text();
  } catch {
    status.textContent = 'Không kết nối được với máy chủ.';
  } finally {
    button.disabled = false;
  }
});
</script>
</html>
"""


class UploadHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def reply(self, code, message, content_type="text/plain"):
        body = message.encode()
        self.send_response(code)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.reply(200, PAGE, "text/html")
        else:
            self.reply(404, "Không tìm thấy trang.")

    def do_POST(self):
        if self.path != "/upload":
            self.reply(404, "Không tìm thấy trang.")
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            size = 0
        if not 0 < size <= MAX_BYTES:
            self.reply(413, "Chọn tệp có kích thước từ 1 byte đến 2 MiB.")
            return

        try:
            remaining = size
            while remaining:
                chunk = self.rfile.read1(min(remaining, 64 * 1024))
                if not chunk:
                    self.reply(400, "Tệp gửi chưa đầy đủ.")
                    return
                remaining -= len(chunk)
        except TimeoutError:
            self.reply(408, "Hết thời gian chờ dữ liệu.")
            return
        self.reply(200, f"Đã nhận {size:,} byte.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8503)
    args = parser.parse_args()
    with HTTPServer((args.host, args.port), UploadHandler) as server:
        print(f"http://{args.host}:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
