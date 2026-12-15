"""Write deterministic synthetic IoT-23 v1 logs for the Day 4 walkthrough."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "examples" / "iot23" / "captures"
FIELDS = (
    "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration "
    "orig_bytes resp_bytes conn_state local_orig local_resp missed_bytes history "
    "orig_pkts orig_ip_bytes resp_pkts resp_ip_bytes"
).split()
TYPES = (
    "time string addr port addr port enum string interval count count string "
    "bool bool count string count count count count"
).split()


def write_capture(number: int) -> None:
    capture = ROOT / f"sample-{number:02}" / "bro" / "conn.log.labeled"
    capture.parent.mkdir(parents=True, exist_ok=True)
    label_separator = "   " if number % 2 else "\t"
    rows = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        "#open\t2020-01-01-00-00-00",
        "\t".join(["#fields", *FIELDS, label_separator.join(("tunnel_parents", "label", "detailed-label"))]),
        "\t".join(["#types", *TYPES, label_separator.join(("set[string]", "string", "string"))]),
    ]
    samples = [
        ("udp", "dns", 53, "0.01", 30, 60, "SF", "Benign", "-"),
        ("tcp", "ssl", 443, "0.2", 300, 500, "SF", "Benign", "-"),
        ("tcp", "-", 8080, "-", "-", "-", "S0", "Malicious", "Synthetic"),
        ("tcp", "-", 8443, "0.05", 6, 0, "REJ", "Malicious", "Synthetic"),
    ]
    if number == 1:
        samples.append(("tcp", "-", 80, "-", "-", "-", "S0", "-", "-"))
    if number == 2:
        samples.append(("tcp", "-", 80, "-", "-", "-", "S0", "Unknown", "-"))
    if number == 3:
        samples.append(("tcp", "-", 80, "-", "-", "-", "S0", "", ""))
    for index, (proto, service, port, duration, sent, received, state, label, detail) in enumerate(samples):
        values = (
            f"{1577836800 + number}.{index:06}", f"CSample{number:02}{index}",
            f"192.0.2.{number}", 49000 + index, "198.51.100.10", port,
            proto, service, duration, sent, received, state, "-", "-", 0, "-",
            1, 40, int(received not in ("-", 0)), 0 if received in ("-", 0) else 40,
        )
        labels = label_separator.join(("-", label, detail)) if label else "-"
        rows.append("\t".join([*(str(value) for value in values), labels]))
    rows.append("#close\t2020-01-01-00-00-10")
    capture.write_text("\n".join(rows) + "\n", encoding="utf-8")


if __name__ == "__main__":
    for capture_number in range(1, 7):
        write_capture(capture_number)
