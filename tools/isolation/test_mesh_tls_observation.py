import tempfile
import unittest
from pathlib import Path
from mesh_tls_observation import evaluate_attempts, stage_sources, MAX_BYTES


def line(port):
    return (f'123 connect(3, {{sa_family=AF_INET, sin_port=htons({port}), '
            'sin_addr=inet_addr("127.0.0.1")}, 16) = -1 EINPROGRESS (Operation now in progress)\n').encode()


class MeshTraceTests(unittest.TestCase):
    def test_exact_parent_port_sequence(self):
        expected = (12000, 12001, 12002, 12000, 12000)
        trace = b"".join(map(line, expected))
        self.assertTrue(evaluate_attempts(trace, expected))
        for raw in (trace + line(12003), trace[:-1], trace.replace(b"AF_INET", b"AF_UNIX"),
                    trace.replace(b"127.0.0.1", b"192.0.2.1"),
                    trace.replace(b"-1 EINPROGRESS (Operation now in progress)", b"0"),
                    b" " * (MAX_BYTES + 1), b""):
            self.assertFalse(evaluate_attempts(raw, expected))
        self.assertFalse(evaluate_attempts(trace, (12001, 12000, 12002, 12000, 12000)))

    def test_mismatched_source_is_never_staged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = root / "examples" / "owner-contracts"
            sources.mkdir(parents=True)
            (sources / "instance-loopback-tls.mjs").write_text("untrusted")
            output = root / "output"
            output.mkdir()
            with self.assertRaises(ValueError):
                stage_sources(root, output)
            self.assertEqual(list(output.iterdir()), [])
