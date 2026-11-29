import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

if sys.platform.startswith("linux"):
    from bomlab.engine import classify, expected_output, run_child, setting_errors
from bomlab.report import render


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux execution engine")
class OutcomeTests(unittest.TestCase):
    def result(self, code=0, out="", err="", timeout=False):
        return {"returncode": code, "stdout": out, "stderr": err, "timed_out": timeout}

    def test_unexplained_crash_is_not_claimed_as_prevention(self):
        self.assertEqual(classify(self.result(-11), False), "crash_unclassified")

    def test_goal_has_positive_evidence_even_if_process_later_crashes(self):
        self.assertEqual(classify(self.result(-11, "GOAL_REACHED:adjacent_marker\n"), False), "goal_reached")

    def test_asan_startup_failure_is_not_a_memory_error_diagnosis(self):
        self.assertEqual(classify(self.result(-11, err="AddressSanitizer:DEADLYSIGNAL"), False),
                         "crash_unclassified")

    def test_valid_input_requires_exact_output(self):
        self.assertEqual(classify(self.result(out="wrong"), True, "expected"), "regression_failure")

    def test_rejection_requires_exit_code_and_marker(self):
        self.assertEqual(classify(self.result(0, err="INPUT_REJECTED:"), False), "no_observed_violation")
        self.assertEqual(classify(self.result(2, err="INPUT_REJECTED:"), False), "input_rejected")

    def test_timeout_classification(self):
        self.assertEqual(classify(self.result(timeout=True), False), "timeout")

    def test_checksum_oracle(self):
        self.assertEqual(expected_output("hello", 2),
                         "OK checksum=" + str(int(expected_output("hello").split("=")[1]) * 2) + "\n")

    def test_missing_verification_fails(self):
        observed = dict(pie=False, nx=False, relro=False, bind_now=False,
                        asan_symbol=False, stack_check_symbol=False, fortify_copy_symbol=False)
        self.assertTrue(setting_errors("hardened", "stack_copy", "vulnerable", observed))

    def test_timeout_kills_child_and_descendant(self):
        with tempfile.TemporaryDirectory() as folder:
            marker = str(Path(folder) / "survived")
            child = "import time,pathlib; time.sleep(0.5); pathlib.Path(" + repr(marker) + ").touch()"
            parent = "import subprocess,sys,time; subprocess.Popen([sys.executable,'-c'," + repr(child) + "]); time.sleep(10)"
            result = run_child([sys.executable, "-c", parent], timeout=0.1)
            self.assertTrue(result["timed_out"])
            import time
            time.sleep(0.7)
            self.assertFalse(Path(marker).exists())

    def test_no_credentials_in_child_environment(self):
        from bomlab.engine import child_environment
        with patch.dict(os.environ, {"GITHUB_TOKEN": "do-not-inherit", "LD_PRELOAD": "bad.so"}):
            env = child_environment()
            self.assertNotIn("GITHUB_TOKEN", env)
            self.assertNotIn("LD_PRELOAD", env)


class ReportTests(unittest.TestCase):
    def test_diagnostics_and_environment_are_escaped(self):
        result = {
            "environment": {"compiler": "<script>alert(1)</script>"},
            "security": [], "benchmarks": {"rows": []},
            "address_observations": [], "validation_errors": ["<img src=x>"],
        }
        output = render(result, {"entries": []})
        self.assertNotIn("<script>", output)
        self.assertNotIn("<img src=x>", output)
        self.assertIn("&lt;script&gt;", output)
        self.assertIn("CHECKS FAILED", output)


if __name__ == "__main__":
    unittest.main()
