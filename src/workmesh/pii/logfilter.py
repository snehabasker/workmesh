"""Keep PII out of application logs.

Logs are copied to more places (log shippers, SIEM, support tickets) and kept longer than any
database, so they are where PII leaks in practice. `PIIRedactingFilter` rewrites every record
before any handler formats it: the message, its args and the exception text.
"""

from __future__ import annotations

import logging

from workmesh.pii.detect import PIIDetector
from workmesh.pii.mask import redact


class PIIRedactingFilter(logging.Filter):
    def __init__(self, detector: PIIDetector) -> None:
        super().__init__()
        self.detector = detector

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage(), self.detector)
        record.args = ()
        if record.exc_info:
            text = logging.Formatter().formatException(record.exc_info)
            record.exc_text = redact(text, self.detector)
            record.exc_info = None
        return True


def install(detector: PIIDetector, logger: logging.Logger | None = None) -> PIIRedactingFilter:
    """Attach to every handler of `logger` (root by default) so no path bypasses it."""
    f = PIIRedactingFilter(detector)
    target = logger or logging.getLogger()
    for h in target.handlers:
        h.addFilter(f)
    target.addFilter(f)
    return f
