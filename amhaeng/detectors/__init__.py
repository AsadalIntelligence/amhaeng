"""Detection engines for the Asadal Intelligence amhaeng MCP server."""

from amhaeng.detectors.github_forensics import audit_github
from amhaeng.detectors.linguistic_unicode import scan_linguistic
from amhaeng.detectors.resume_ttp_matcher import analyze_resume
from amhaeng.detectors.supply_chain_ioc import scan_dependencies

__all__ = [
    "analyze_resume",
    "audit_github",
    "scan_dependencies",
    "scan_linguistic",
]
