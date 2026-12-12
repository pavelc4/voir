import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


RUNNER = Path(__file__).with_name("adb-runner.py")
FAKE_ADB = r'''#!/usr/bin/env python3
import json, os, re, sys
args = sys.argv[1:]
with open(os.environ["FAKE_ADB_LOG"], "a") as log:
    log.write(json.dumps(args) + "\n")
mode = os.environ.get("FAKE_ADB_MODE", "ok")
if mode == "offline":
    print("device offline", file=sys.stderr)
    sys.exit(1)
if args[2] == "push":
    sys.exit(1 if mode == "push-fails" else 0)
command = args[-1]
if "ro.kernel.qemu" in command:
    print("other" if mode == "wrong-device" else "marble")
    print("arm64-v8a")
    print("1" if mode == "emulator" else "")
    print("dc9358e0\n6.6.144\n37")
elif command == "su -c 'id -u'":
    print("2000" if mode == "not-root" else "0")
elif command.startswith("mktemp "):
    print("/data/local/tmp/voir-test.a1b2c3")
elif "__VOIR_EXIT_" in command:
    marker = re.search(r"(__VOIR_EXIT_[0-9a-f]+__:)", command)[1]
    count = 0 if mode == "zero-tests" else 3
    print(f"test result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;")
    if mode != "lost-status":
        print(marker + ("17" if mode == "test-fails" else "0"))
    sys.exit(17 if mode == "test-fails" else 0)
elif "rm -f" in command:
    sys.exit(1 if mode == "cleanup-fails" else 0)
else:
    print("unexpected command: " + command, file=sys.stderr)
    sys.exit(2)
'''


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="voir-runner-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        adb = self.root / "adb"
        adb.write_text(FAKE_ADB)
        adb.chmod(0o700)
        self.binary = self.root / "test binary"
        self.binary.write_text("fixture")
        self.log = self.root / "adb.jsonl"

    def run_runner(self, mode="ok", args=(), serial="dc9358e0"):
        env = os.environ.copy()
        env.update(
            PATH=str(self.root) + os.pathsep + env["PATH"],
            FAKE_ADB_LOG=str(self.log),
            FAKE_ADB_MODE=mode,
            VOIR_ANDROID_DEVICE="marble",
        )
        env.pop("ANDROID_SERIAL", None)
        if serial is not None:
            env["ANDROID_SERIAL"] = serial
        return subprocess.run(
            ["python3", str(RUNNER), str(self.binary), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_requires_explicit_serial_without_touching_adb(self):
        result = self.run_runner(serial=None)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.log.exists())

    def test_missing_device_wrong_identity_emulator_and_non_root_fail_before_push(self):
        for mode in ["offline", "wrong-device", "emulator", "not-root"]:
            with self.subTest(mode=mode):
                self.log.unlink(missing_ok=True)
                result = self.run_runner(mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(any("push" in call for call in self.calls()))

    def test_pass_forwards_arguments_and_cleans_only_its_remote_directory(self):
        args = ["name with space", "--exact", "quote'$(unsafe)", "line\nbreak"]
        result = self.run_runner(args=args)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        invocation = next(call[-1] for call in calls if "__VOIR_EXIT_" in call[-1])
        script = shlex.split(invocation)[2]
        binary_line = next(line for line in script.splitlines() if line.startswith("/data/"))
        # shlex parses the full command to preserve a quoted newline argument.
        command = script[script.index(binary_line):script.index("\nstatus=$?")]
        self.assertEqual(shlex.split(command)[1:], args)
        cleanup = calls[-1][-1]
        self.assertIn("/data/local/tmp/voir-test.a1b2c3", cleanup)
        self.assertNotIn("rm -r", cleanup)

    def test_remote_failure_retains_exit_status_and_cleans_up(self):
        result = self.run_runner("test-fails")
        self.assertEqual(result.returncode, 17)
        self.assertIn("rm -f", self.calls()[-1][-1])

    def test_lost_status_zero_tests_and_cleanup_failure_cannot_pass(self):
        for mode in ["lost-status", "zero-tests", "cleanup-fails"]:
            with self.subTest(mode=mode):
                self.log.unlink(missing_ok=True)
                result = self.run_runner(mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("rm -f", self.calls()[-1][-1])

    def test_failed_deployment_cleans_up_without_running_the_binary(self):
        result = self.run_runner("push-fails")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any("__VOIR_EXIT_" in call[-1] for call in self.calls()))
        self.assertIn("rm -f", self.calls()[-1][-1])


if __name__ == "__main__":
    unittest.main()
