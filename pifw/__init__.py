"""pifw - Prompt-Injection Firewall for web-browsing LLM agents.

Layers:
  1. extract   : HTML -> segments with visibility / provenance info
  2. normalize : defeat obfuscation (zero-width, homoglyphs, Arabic tricks, encodings)
  3. detector  : rules (EN/AR) + structural signals + optional ML classifier
  4. policy    : capability / taint based checks on tool calls at execution time
  5. dual_llm  : planner never sees untrusted text; quarantined model returns typed data
"""
from .detector import Detector, Verdict
from .firewall import Firewall, ScanResult
from .policy import Decision, PolicyEngine, ToolCall

__all__ = ["Decision", "Detector", "Firewall", "PolicyEngine", "ScanResult", "ToolCall", "Verdict"]
__version__ = "0.1.0"
