"""Typed execution contracts shared by persistence and local workers."""

from enum import Enum


class JobState(str, Enum):
    QUEUED = "QUEUED"
    CLAIMED = "CLAIMED"
    RUNNING = "RUNNING"
    CANCEL_REQUESTED = "CANCEL_REQUESTED"
    CANCELLED = "CANCELLED"
    RECOVERABLE = "RECOVERABLE"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class CheckState(str, Enum):
    COMPLETED = "COMPLETED"
    DEGRADED = "DEGRADED"
    UNKNOWN = "UNKNOWN"
    NOT_ASSESSED = "NOT_ASSESSED"
    FAILED = "FAILED"


class ScanState(str, Enum):
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class LostOwnership(RuntimeError):
    """A stale worker must stop and cannot commit assessment evidence."""


class RetryablePreparationError(RuntimeError):
    """Only pre-execution, side-effect-free preparation may be retried."""
