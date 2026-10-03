"""PhishForensics: forensic analysis of phishing email.

Run ``python -m phishforensics --help`` for the command line.
"""

from .analyzer import AnalysisOptions, AnalysisResult, analyse_message, analyse_paths
from .model import Attachment, AuthResult, Finding, Message, Severity

__version__ = "1.0.0"

__all__ = [
    "AnalysisOptions",
    "AnalysisResult",
    "analyse_message",
    "analyse_paths",
    "Attachment",
    "AuthResult",
    "Finding",
    "Message",
    "Severity",
    "__version__",
]