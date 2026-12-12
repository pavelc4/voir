#!/usr/bin/env python3
"""Run Rust libtest binaries on a selected physical Android device as root."""

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import uuid


def main():
    if len(sys.argv) < 2 or not Path(sys.argv[1]).is_file():
        raise RuntimeError("expected a test binary followed by optional libtest arguments")
    serial = os.environ.get("ANDROID_SERIAL", "")
    if not serial:
        raise RuntimeError("set ANDROID_SERIAL to the intended physical device")
    expected_device = os.environ.get("VOIR_ANDROID_DEVICE", "marble")

    def adb(*args, check=True):
        command = ["adb", "-s", serial, *args]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        if check and result.returncode:
            raise RuntimeError(f"{shlex.join(command)} failed: {result.stderr.strip()}")
        return result

    def root(script, check=True):
        return adb("shell", "su -c " + shlex.quote(script), check=check)

    identity = adb(
        "shell",
        "getprop ro.product.device; getprop ro.product.cpu.abi; "
        "getprop ro.kernel.qemu; getprop ro.serialno; uname -r; "
        "getprop ro.build.version.sdk",
    ).stdout.splitlines()
    if len(identity) != 6:
        raise RuntimeError("incomplete device identity response")
    device, abi, emulator, hardware_serial, kernel, sdk = identity
    if device != expected_device or abi != "arm64-v8a" or not hardware_serial:
        raise RuntimeError(f"unexpected device identity: {identity!r}")
    if serial.startswith("emulator-") or emulator not in ("", "0"):
        raise RuntimeError("a physical Android device is required")
    if root("id -u").stdout.strip() != "0":
        raise RuntimeError("su did not provide UID 0; unprivileged fallback is forbidden")
    print("voir device: " + json.dumps({
        "serial": serial, "hardware_serial": hardware_serial, "device": device,
        "abi": abi, "kernel": kernel, "sdk": sdk,
    }), flush=True)

    remote = adb("shell", "mktemp -d /data/local/tmp/voir-test.XXXXXXXX").stdout.strip()
    if not re.fullmatch(r"/data/local/tmp/voir-test\.[A-Za-z0-9]+", remote):
        raise RuntimeError(f"invalid temporary device path: {remote!r}")
    binary = remote + "/test"
    status = 1
    try:
        adb("push", sys.argv[1], binary)
        marker = "__VOIR_EXIT_" + uuid.uuid4().hex + "__:"
        command = shlex.join([binary, *sys.argv[2:]])
        script = f"""set -eu
uid=$(id -u)
[ "$uid" = 0 ] || exit 1
[ "$(getprop ro.product.device)" = {shlex.quote(expected_device)} ] || exit 1
[ "$(getprop ro.serialno)" = {shlex.quote(hardware_serial)} ] || exit 1
[ "$(getprop ro.product.cpu.abi)" = arm64-v8a ] || exit 1
printf 'voir verified_uid=%s\\n' "$uid"
id -Z
chmod 700 {shlex.quote(binary)}
set +e
{command}
status=$?
printf '\\n{marker}%s\\n' "$status"
exit "$status"
"""
        print("voir command: " + shlex.join(["adb", "-s", serial, "shell",
                                            "su -c " + shlex.quote(script)]), flush=True)
        result = root(script, check=False)
        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        lines = result.stdout.splitlines()
        match = re.fullmatch(re.escape(marker) + r"(\d{1,3})", lines[-1] if lines else "")
        if not match or int(match[1]) > 255:
            raise RuntimeError("missing or invalid remote test exit status")
        status = int(match[1])
        if result.returncode != status:
            raise RuntimeError(f"adb exit {result.returncode} differs from test exit {status}")
        if status == 0 and not re.search(
            r"test result: ok\. [1-9]\d* passed; 0 failed; 0 ignored; "
            r"0 measured; \d+ filtered out;",
            result.stdout,
        ):
            raise RuntimeError("expected executed libtest cases; empty or skipped suites cannot pass")
    finally:
        cleanup = root(
            f"rm -f {shlex.quote(binary)} && rmdir {shlex.quote(remote)}", check=False
        )
        if cleanup.returncode:
            sys.stderr.write(cleanup.stderr)
            if status == 0:
                raise RuntimeError(f"could not clean up {remote}")
            print(f"voir cleanup failed: {remote}", file=sys.stderr)
    return status


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError) as error:
        print(f"voir adb runner: {error}", file=sys.stderr)
        sys.exit(1)
