"""Typed exception hierarchy for KernelGuard."""

from __future__ import annotations


class KernelGuardError(Exception):
    """Base exception for all KernelGuard errors."""


class ConfigError(KernelGuardError):
    """Raised when runtime configuration is invalid or unsafe."""


class PolicyError(KernelGuardError):
    """Raised when a security policy fails schema or semantic validation."""


class UnsupportedPlatformError(KernelGuardError):
    """Raised when live eBPF execution is attempted on a non-Linux platform."""


class BPFUnavailableError(KernelGuardError):
    """Raised when BCC, Linux headers, or required kernel features are missing."""


class InsufficientPrivilegeError(KernelGuardError):
    """Raised when the process lacks root/CAP_BPF/CAP_PERFMON/CAP_SYS_ADMIN."""


class BPFRuntimeError(KernelGuardError):
    """Raised when compiling, attaching, reading, or updating BPF maps fails."""


class StorageError(KernelGuardError):
    """Raised when the SQLite audit store encounters a fatal error."""


class AlertError(KernelGuardError):
    """Raised when alert sink configuration is invalid or insecure."""
