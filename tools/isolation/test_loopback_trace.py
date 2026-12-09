import unittest
from loopback_trace import evaluate, MAX_BYTES


def line(port, outcome="0"):
    return (f'123 connect(3, {{sa_family=AF_INET, sin_port=htons({port}), '
            f'sin_addr=inet_addr("127.0.0.1")}}, 16) = {outcome}\n').encode()


class TraceTests(unittest.TestCase):
    def test_success_and_refused_are_both_attempts(self):
        raw = line(12000) + line(12001, "-1 ECONNREFUSED (Connection refused)")
        self.assertEqual(evaluate(raw, ((12000, "connected"), (12001, "refused"))),
                         {"matched": True, "attempts": 2, "connected": 1, "refused": 1})
        self.assertFalse(evaluate(raw, ((12000, "connected"),))["matched"])
        self.assertFalse(evaluate(raw, ((12000, "refused"), (12001, "connected")))["matched"])

    def test_mismatch_and_unsupported_records(self):
        good = line(12000)
        for raw in (b"", good[:-1], good + good, line(12001),
                    good.replace(b"AF_INET", b"AF_INET6"),
                    good.replace(b"127.0.0.1", b"192.0.2.1"),
                    good.replace(b" = 0", b" <unfinished ...>"),
                    line(12000, "-1 EINPROGRESS (Operation now in progress)"),
                    good + b"+++ exited with 0 +++\n", b"\xff", b" " * (MAX_BYTES + 1)):
            self.assertFalse(evaluate(raw, ((12000, "connected"),))["matched"])

    def test_invalid_policy(self):
        for expected in (None, (), [12000], (True,), (0,), (65536,), ((12000, "connected"),) * 17):
            self.assertFalse(evaluate(line(12000), expected)["matched"])


if __name__ == "__main__":
    unittest.main()
