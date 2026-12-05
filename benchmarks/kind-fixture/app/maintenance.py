import subprocess

import settings


LOG_DIR = settings.ROOT / "data" / "logs"


def compress_logs(pattern):
    done = subprocess.run(
        f"tar czf /tmp/logs.tgz {LOG_DIR}/{pattern}", shell=True, capture_output=True, text=True
    )
    return done.returncode
