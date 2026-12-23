"""Synthetic post-measurement tests. No privileges, devices or traffic."""
import copy
import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1] / "experiments"
with patch.object(sys, "path", [str(HERE)] + sys.path):
    import run_experiments as app


class B1Reporting(unittest.TestCase):
    def invoke(self, results, write_error=None):
        before = copy.deepcopy(results)
        saved, lines = [], []

        def write(fd, data):
            if write_error is not None:
                raise write_error
            lines.append((fd, data.decode("ascii")))
            return len(data)

        with patch.object(sys, "argv", ["test"]), patch.object(app, "sys", platform="linux"), \
                patch.object(app, "os", path=os.path, write=write) as system, \
                patch.object(app, "shutil"), patch.object(app, "Runner") as runner, \
                patch.object(app.evidence, "manifest", return_value={}), \
                patch.object(app, "sha256", return_value="fixture"), \
                patch.object(app, "write_json", side_effect=lambda _, d: saved.append(json.loads(json.dumps(d)))), \
                patch("sys.stdout", new_callable=io.StringIO) as stdout:
            system.geteuid.return_value = 0
            system.access.return_value = True
            r = runner.return_value
            r.run_id, r.build, r.results_dir, r.evidence_dir = "fixture", ".", ".", "."
            r.sessions, r.tools = {}, {}
            r.environment.return_value = {}
            r.run.return_value = results, 1, 2
            code = app.main()

        self.assertEqual(results, before)
        self.assertEqual(len(saved), 1)
        for key, original in before.items():
            exp = saved[0]["experiments"][key]
            self.assertEqual(exp["measurements"], original.get("measurements"))
            self.assertEqual(exp["criteria"], original["criteria"])
            self.assertEqual(exp["verdict"], app.verdict(original["criteria"]))
        self.assertIn("results: ", stdout.getvalue())
        return code, lines

    def fixture(self, ratio, rates, evaluable=True):
        spec = json.loads((HERE / "preregistration.json").read_text(encoding="utf-8"))
        b1 = next(c for c in spec["experiments"]["B"]["criteria"] if c["id"] == "B1")
        rows = [{"rep": i, "bulk": {"mbit_per_s": x}, "rtt": {"median_us": 25}} for i, x in enumerate(rates)]
        base = [{"rep": i, "bulk": {"mbit_per_s": 100}} for i in range(5)]
        runs = {"baseline": base, "collector": rows}
        return {"B": {"criteria": [app.criterion(b1, ratio, evaluable=evaluable)],
                      "measurements": {"repetitions": 5, "runs": runs}}}

    def check_rates(self, results, expected, median, status):
        code, lines = self.invoke(results)
        self.assertEqual(code, status)
        self.assertEqual(len(lines), 2)
        for (fd, line), cond in zip(lines, ("baseline", "collector")):
            self.assertEqual(fd, 2)
            self.assertTrue(line.startswith("   B1 " + cond + " Mbit/s "))
            data = json.loads(line.split(" Mbit/s ")[1])
            self.assertEqual(data["by_rep"], expected if cond == "collector" else [100] * 5)
            self.assertEqual(data["median"], median if cond == "collector" or median is None else 100)

    def test_threshold_and_order(self):
        for ratio, rates, median, status in [
                (0.9, [90] * 5, 90, 0), (0.8999, [89.99] * 5, 89.99, 1),
                (0.385, [38.5] * 5, 38.5, 1), (2.4, [250, 40, 240, 30, 260], 240, 0)]:
            with self.subTest(ratio=ratio):
                self.check_rates(self.fixture(ratio, rates), rates, median, status)

    def test_incomplete_preserves_positions_and_suppresses_medians(self):
        for gap in ("no row", "no bulk", "no rate", "zero", "missing RTT"):
            with self.subTest(gap=gap):
                rates = [100] * 5
                results = self.fixture(1.0, rates, evaluable=False)
                rows = results["B"]["measurements"]["runs"]["collector"]
                if gap == "no row":
                    del rows[1]
                elif gap == "no bulk":
                    del rows[1]["bulk"]
                elif gap == "no rate":
                    rows[1]["bulk"] = {}
                elif gap == "zero":
                    rows[1]["bulk"]["mbit_per_s"] = 0
                else:
                    rows[1]["rtt"] = {}
                rates[1] = {"zero": 0, "missing RTT": 100}.get(gap)
                self.check_rates(results, rates, None, 0)

    def test_absent_condition(self):
        results = self.fixture(None, [], evaluable=False)
        del results["B"]["measurements"]["runs"]["collector"]
        self.check_rates(results, [None] * 5, None, 0)

    def test_diagnostic_errors_preserve_status(self):
        for ratio, status in [(0.5, 1), (1.0, 0)]:
            results = self.fixture(ratio, [ratio * 100] * 5)
            self.assertEqual(self.invoke(results, BrokenPipeError()), (status, []))
            with patch.object(app.statistics, "median", side_effect=RuntimeError("formatter")) as median:
                self.assertEqual(self.invoke(results), (status, []))
                median.assert_called_once()
            results["B"]["measurements"] = None
            self.assertEqual(self.invoke(results), (status, []))

    def test_other_verdicts(self):
        results = self.fixture(1.0, [100] * 5)
        results["A"] = {"criteria": [{"id": "A1", "verdict": "fail"}]}
        self.assertEqual(self.invoke(results)[0], 1)
        results["B"] = self.fixture(None, [], evaluable=False)["B"]
        self.assertEqual(self.invoke(results, BrokenPipeError()), (1, []))
        self.assertEqual(self.invoke({"B": {"criteria": [{"id": "B", "verdict": "error"}]}}), (1, []))
        self.assertEqual(self.invoke({"A": {"criteria": [{"id": "A1", "verdict": "pass"}]}}), (0, []))
