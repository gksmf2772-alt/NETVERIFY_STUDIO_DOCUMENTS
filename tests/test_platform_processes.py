from __future__ import annotations

import json
import subprocess
import sys
import unittest


class PlatformProcessTest(unittest.TestCase):
    def test_engine_worker_and_storage_are_distinct_native_processes(self) -> None:
        roles = ("engine", "worker", "storage")
        processes = [
            subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    (
                        "from netverify.platform_runtime.processes import "
                        f"{role}_main; raise SystemExit({role}_main())"
                    ),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
            )
            for role in roles
        ]
        try:
            ready = [json.loads(process.stdout.readline()) for process in processes]
            self.assertEqual({item["role"] for item in ready}, set(roles))
            self.assertEqual(len({item["pid"] for item in ready}), len(roles))
            self.assertTrue(all(item["runtime_support"] == "windows11-baseline" for item in ready))
            for process in processes:
                assert process.stdin is not None
                process.stdin.write("ping\nstop\n")
                process.stdin.flush()
            outputs = [process.communicate(timeout=5) for process in processes]
            for process, (stdout, stderr) in zip(processes, outputs, strict=True):
                self.assertEqual(process.returncode, 0, stderr)
                events = [json.loads(line)["event"] for line in stdout.splitlines()]
                self.assertEqual(events, ["pong", "stopped"])
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
