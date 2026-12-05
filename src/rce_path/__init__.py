"""Public, static-first API. Importing this package does not load AI SDKs."""

from ._version import __version__ as __version__
from .config import ScanConfig
from .findings import Finding, ScanReport
from .ingest import scan

__all__ = ["Finding", "ScanConfig", "ScanReport", "scan"]
