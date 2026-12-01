"""One logger per laptop role, writing to console and to logs/<role>_<ts>.log.

The log file is exactly what gets pasted into the IEEE paper's "Results"
section and screenshotted for the slides, so every security-relevant event
(handshake, fingerprint, attack detected, attack NOT detected) is logged at
INFO or WARNING, not just printed.
"""
import logging
import os
import sys
import time

from securevoice.config import LOG_DIR


def get_logger(role: str) -> logging.Logger:
    logger = logging.getLogger(f"securevoice.{role}")
    if logger.handlers:
        return logger
    logger.setLevel(logging.DEBUG)

    fmt = logging.Formatter("%(asctime)s [%(levelname)-7s] %(name)s: %(message)s", "%H:%M:%S")

    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(fmt)
    console.setLevel(logging.INFO)
    logger.addHandler(console)

    ts = time.strftime("%Y%m%d_%H%M%S")
    path = os.path.join(LOG_DIR, f"{role}_{ts}.log")
    fileh = logging.FileHandler(path, encoding="utf-8")
    fileh.setFormatter(fmt)
    fileh.setLevel(logging.DEBUG)
    logger.addHandler(fileh)

    logger.info("log file: %s", path)
    return logger
