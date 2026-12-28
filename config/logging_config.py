"""Shared logging setup."""

from __future__ import annotations

import logging

from .settings import SETTINGS


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter("%(asctime)s | %(levelname)-7s | %(name)s | %(message)s"))
        logger.addHandler(h)
    logger.setLevel(getattr(logging, SETTINGS.log_level.upper(), logging.INFO))
    return logger
