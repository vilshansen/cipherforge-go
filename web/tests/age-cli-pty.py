import os
import shutil
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, ".build", "web-prod", "pylibs"))
from winpty import PtyProcess  # noqa: E402

AGE = os.environ.get("AGE_PATH") or shutil.which("age") or "age"

mode = sys.argv[1]
passphrase = sys.argv[2]
args = sys.argv[3:]
if mode == "encrypt":
    cmd = [AGE, "-p"] + args
elif mode == "decrypt":
    cmd = [AGE, "--decrypt"] + args
else:
    raise SystemExit("mode must be encrypt or decrypt")

proc = PtyProcess.spawn(cmd)
transcript = ""
sent = 0
deadline = time.time() + 90
while proc.isalive() and time.time() < deadline:
    try:
        data = proc.read(1024)
    except EOFError:
        break
    except Exception as ex:
        transcript += f"\n[read error {ex}]"
        break
    if data:
        transcript += data
        low = transcript.lower()
        if sent == 0 and ("enter passphrase" in low or "passphrase" in low):
            time.sleep(0.1)
            proc.write(passphrase + "\r")
            sent = 1
        elif sent == 1 and "confirm passphrase" in low:
            time.sleep(0.1)
            proc.write(passphrase + "\r")
            sent = 2
    time.sleep(0.02)
try:
    proc.close()
except Exception:
    pass
sys.stdout.buffer.write(transcript.encode("utf-8", "replace"))
sys.stdout.flush()
raise SystemExit(0 if os.path.exists(args[args.index("-o") + 1]) else 1)
