"""Run the four documented workloads sequentially, each in a fresh interpreter."""

import json
import subprocess
import sys


def main() -> None:
    for pages in (100, 1000):
        for workers in (3, 10):
            output = subprocess.check_output(
                [
                    sys.executable,
                    "-m",
                    "zeuskiller",
                    "benchmark",
                    "--pages",
                    str(pages),
                    "--workers",
                    str(workers),
                ],
                text=True,
            )
            print(json.dumps(json.loads(output)), flush=True)


if __name__ == "__main__":
    main()
