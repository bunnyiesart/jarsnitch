"""JarSnitch: static-first malware triage for untrusted Minecraft mod jars."""

from .scanner import scan
from .scoring import Indicator, Report, Severity, Verdict

__all__ = ["Indicator", "Report", "Severity", "Verdict", "scan"]
