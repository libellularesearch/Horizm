"""horizm: Deterministic artifact sealing, static verification, and trusted QA."""

from .qa_runner import QAResult, run_verified_qa
from .sealer import SealError, seal_bundle
from .verifier import VerificationResult, verify_bundle

__all__ = [
    "QAResult",
    "SealError",
    "VerificationResult",
    "run_verified_qa",
    "seal_bundle",
    "verify_bundle",
]

__version__ = "0.1.0"
