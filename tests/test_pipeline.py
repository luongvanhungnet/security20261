import json
import shutil
import unittest
from pathlib import Path
from subprocess import CalledProcessError
from tempfile import TemporaryDirectory
from unittest.mock import patch

from sentinelnet.pipeline import normalize_file, run_capture

SAMPLE_PCAP = (
    Path(__file__).resolve().parent.parent / "examples" / "pcap" / "day01-tcp-dns.pcap"
)


class CapturePipelineTest(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(self.enterContext(TemporaryDirectory()))
        self.output = self.workspace / "output"

    @patch("sentinelnet.extraction.shutil.which", return_value=None)
    def test_sample_fallback_is_repeatable_and_joins_dns_to_conn(self, _which):
        renamed_pcap = self.workspace / "copy.pcap"
        shutil.copyfile(SAMPLE_PCAP, renamed_pcap)
        for _ in range(2):
            report = run_capture(renamed_pcap, self.output, "sample")
            self.assertEqual(report.log_source, "sample")
            self.assertEqual(report.normalization.accepted, 2)
            self.assertEqual(report.normalization.rejected, 0)

        records = [
            json.loads(line)
            for line in (self.output / "connections.jsonl").read_text().splitlines()
        ]
        dns = json.loads((self.output / "dns.log").read_text())
        udp, tcp = records
        self.assertEqual(udp["uid"], dns["uid"])
        self.assertEqual(tcp["resp_h"], dns["answers"][0])
        self.assertEqual((tcp["orig_pkts"], tcp["resp_pkts"]), (4, 2))
        self.assertEqual(tcp["capture_id"], "sample")
        self.assertEqual(json.loads((self.output / "normalization-report.json").read_text()), {
            "capture_id": "sample",
            "log_source": "sample",
            "normalization": {"accepted": 2, "rejected": 0, "reasons": {}},
        })

    @patch("sentinelnet.extraction.shutil.which", return_value=None)
    def test_fallback_rejects_different_content_with_the_same_filename(self, _which):
        different_pcap = self.workspace / SAMPLE_PCAP.name
        different_pcap.write_bytes(b"other capture")
        with self.assertRaisesRegex(ValueError, "fallback requires the bundled"):
            run_capture(different_pcap, self.output, "other")
        self.assertEqual(list(self.output.iterdir()), [])

    @patch("sentinelnet.extraction.shutil.which", return_value="/usr/bin/zeek")
    @patch("sentinelnet.extraction.subprocess.run")
    def test_zeek_takes_precedence_and_missing_dns_replaces_previous_log(self, run, _which):
        self.output.mkdir()
        (self.output / "dns.log").write_text("old DNS records")

        def fake_zeek(command, *, cwd, check):
            self.assertEqual(command[:3], ["/usr/bin/zeek", "-r", str(SAMPLE_PCAP)])
            self.assertEqual(Path(command[3]).name, "json-logs.zeek")
            self.assertTrue(check)
            self.assertNotEqual(cwd, self.output)
            (cwd / "conn.log").write_text("{}\n")

        run.side_effect = fake_zeek
        report = run_capture(SAMPLE_PCAP, self.output, "sample")
        self.assertEqual(report.log_source, "zeek")
        self.assertEqual(report.normalization.rejected, 1)
        self.assertEqual((self.output / "dns.log").read_text(), "")

    @patch("sentinelnet.extraction.shutil.which", return_value="/usr/bin/zeek")
    @patch("sentinelnet.extraction.subprocess.run", side_effect=CalledProcessError(1, "zeek"))
    def test_failed_zeek_run_does_not_publish_fallback_or_partial_output(self, _run, _which):
        self.output.mkdir()
        existing = self.output / "conn.log"
        existing.write_text("previous run")
        with self.assertRaises(CalledProcessError):
            run_capture(SAMPLE_PCAP, self.output, "sample")
        self.assertEqual(existing.read_text(), "previous run")
        self.assertEqual(list(self.output.iterdir()), [existing])

    def test_normalize_file_counts_invalid_encoding_and_preserves_input(self):
        source = self.workspace / "input.log"
        source.write_bytes(b"\xef\xbb\xbf{}\n\xff\n")
        report = normalize_file(source, self.output / "connections.jsonl", "sample")
        self.assertEqual(report.reasons, {"missing_field:uid": 1, "invalid_utf8": 1})
        with self.assertRaisesRegex(ValueError, "different files"):
            normalize_file(source, source, "sample")
        self.assertEqual(source.read_bytes(), b"\xef\xbb\xbf{}\n\xff\n")
