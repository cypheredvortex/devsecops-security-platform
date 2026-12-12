"""Launch the local DevSecOps console or run the lab on a prepared Linux host."""

import hashlib
import os
import subprocess
import sys
import venv
from pathlib import Path


ROOT = Path(__file__).resolve().parent
LOCKFILE = ROOT / "app" / "requirements.txt"
CONSOLE = ROOT / "app" / "src" / "console_app.py"


def main():
    if sys.version_info < (3, 12):
        print("Python 3.12 or later is required.", file=sys.stderr)
        return 2

    args = sys.argv[1:]
    if args == ["--lab"]:
        if sys.platform != "linux":
            print("Run python main.py --lab on the prepared Ubuntu lab host.", file=sys.stderr)
            return 2
        return subprocess.call(["bash", str(ROOT / "scripts" / "run-lab.sh")], cwd=ROOT)
    if args in (["--help"], ["-h"]):
        print("python main.py [--port PORT] [--workload-port PORT]\n"
              "python main.py --lab  Run the CI/CD and runtime lab on prepared Ubuntu")
        return 0

    environment = ROOT / ".venv" / "console"
    interpreter = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    stamp = environment / "requirements.sha256"
    fingerprint = hashlib.sha256(LOCKFILE.read_bytes() + sys.version.encode()).hexdigest()
    if not interpreter.is_file() or not stamp.is_file() or stamp.read_text() != fingerprint:
        print("Installing the hash-verified dependencies for the local console…", flush=True)
        venv.EnvBuilder(with_pip=True).create(environment)
        subprocess.run([str(interpreter), "-m", "pip", "install", "--disable-pip-version-check",
                        "--require-hashes", "-r", str(LOCKFILE)], check=True, cwd=ROOT)
        stamp.write_text(fingerprint)
    return subprocess.call([str(interpreter), str(CONSOLE), *args], cwd=ROOT)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Launch failed: {exc}")
