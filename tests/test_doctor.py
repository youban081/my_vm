"""Failure-oriented tests: unknown environment evidence must not become a pass."""
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from tools import doctor


class DoctorTests(unittest.TestCase):
    def setUp(self):
        with (doctor.ROOT / "config/development.toml").open("rb") as stream:
            self.baseline = tomllib.load(stream)
        self.data = {
            "os": {"ID": "ubuntu", "VERSION_ID": "26.04"},
            "architecture": "x86_64", "effective_uid": 1000,
            "kvm": {"status": "available", "api_version": 12},
            "memory_mib": 16384, "disk_free_bytes": 32 * 1024**3,
            "logical_cpus": 4, "python": "3.14.4",
            "tools": {name: {"status": "observed", "version": f"{name} {version} (test)"}
                      for name, version in self.baseline["tools"].items() if name != "python"},
        }

    def test_hardware_prerequisites_can_pass_without_authorizing_execution(self):
        result = doctor.assess_development(self.data, self.baseline)
        self.assertEqual(result["status"], "passed")
        self.assertNotIn("launch_allowed", result)

    def test_unavailable_and_unverified_kvm_are_blockers(self):
        for kvm in [{}, {"status": "unavailable", "errno": 13},
                    {"status": "available", "api_version": True},
                    {"status": "available", "api_version": 13},
                    {"status": "not_built"}]:
            with self.subTest(kvm=kvm):
                data = copy.deepcopy(self.data)
                data["kvm"] = kvm
                self.assertIn("kvm_api", doctor.assess_development(data, self.baseline)["blockers"])

    def test_missing_invalid_and_insufficient_resources_block(self):
        for name in ("memory_mib", "disk_free_bytes", "logical_cpus"):
            for value in (None, True, "unknown", 0):
                with self.subTest(name=name, value=value):
                    data = copy.deepcopy(self.data)
                    data[name] = value
                    self.assertIn(name, doctor.assess_development(data, self.baseline)["blockers"])

    def test_root_os_mismatch_and_tool_drift_block(self):
        data = copy.deepcopy(self.data)
        data["effective_uid"] = 0
        data["os"]["VERSION_ID"] = "24.04"
        data["tools"]["rustc"]["version"] = "rustc 1.99.0"
        result = doctor.assess_development(data, self.baseline)
        self.assertTrue({"non_root", "os", "tool_rustc"} <= set(result["blockers"]))

    def test_memory_parser_rejects_missing_unknown_units_and_negative_sizes(self):
        self.assertEqual(doctor.parse_memory_mib("MemTotal: 8192 kB"), 8)
        for value in ("", "MemTotal: -1 kB", "MemTotal: 8000 MB", "MemTotal: unknown kB"):
            self.assertIsNone(doctor.parse_memory_mib(value))

    def test_observation_distinguishes_missing_permission_and_size_errors(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "data"
            self.assertEqual(doctor.read_observation(path)["status"], "missing")
            path.write_text("observed")
            self.assertEqual(doctor.read_observation(path)["value"], "observed")
            with patch("pathlib.Path.open", side_effect=PermissionError):
                self.assertEqual(doctor.read_observation(path)["status"], "permission_denied")
            path.write_text("x" * (doctor.READ_LIMIT + 1))
            self.assertEqual(doctor.read_observation(path)["reason"], "size_limit")

    @patch("pathlib.Path.is_file", return_value=True)
    @patch("tools.doctor.subprocess.run")
    def test_probe_rejects_malformed_output_and_launch_approval(self, run, _exists):
        for output in ("not json", "[]", '{}',
                       json.dumps({"schema_version": True, "launch_allowed": False,
                                   "kvm": {"status": "available", "api_version": 12}}),
                       json.dumps({"schema_version": 1, "launch_allowed": True,
                                   "kvm": {"status": "available", "api_version": 12}})):
            run.return_value = subprocess.CompletedProcess([], 1, output, "")
            self.assertEqual(doctor.kvm_observation()["status"], "error")
        run.side_effect = subprocess.TimeoutExpired("vmctl", 10)
        self.assertEqual(doctor.kvm_observation()["status"], "error")

    @patch("pathlib.Path.is_file", return_value=True)
    @patch("tools.doctor.subprocess.run")
    def test_probe_accepts_api_observation_with_execution_blocked(self, run, _exists):
        output = json.dumps({"schema_version": 1, "launch_allowed": False,
                             "kvm": {"status": "available", "api_version": 12}})
        run.return_value = subprocess.CompletedProcess([], 1, output, "")
        self.assertEqual(doctor.kvm_observation(), {"status": "available", "api_version": 12})


if __name__ == "__main__":
    unittest.main()
