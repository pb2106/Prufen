"""
agent/ai_verifier_demo.py

Demonstrates the deterministic authorization gate architecture for AI-agent
workflows in Prüfen:

  AI Agent
     |
     v
  Request Verification
     |
     v
  Deterministic Proof Verifier (Groth16 + Public Signal Binding)
     |---- Invalid ----> DENY
     |---- Valid
     v
  Replay / Nonce Check (Atomic Registry)
     |---- Reused  ----> DENY
     |---- Fresh
     v
  Transaction Policy Gate
     |
     v
  ALLOW (Execute age-restricted transaction)

The AI agent can interpret user intent and format responses, but it CANNOT
bypass the cryptographic verifier or authorize a transaction directly.
"""
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional, Set, Tuple
import re


@dataclass
class AuthorizationDecision:
    allowed: bool
    reason: str
    nullifier: Optional[str] = None
    transaction_executed: bool = False


class DeterministicAuthorizationGate:
    """
    Code-enforced authorization boundary that sits between an AI agent and
    any age-restricted transaction tool.
    """

    def __init__(self, verify_fn: Callable[[dict, list, dict], Tuple[bool, str]]):
        """
        verify_fn(proof, public_signals, request_ctx) -> (is_valid, reason)
        """
        self._verify_fn = verify_fn
        self._spent_nullifiers: Set[str] = set()
        self._consumed_nonces: Set[str] = set()
        self.audit_log: list = []

    def authorize_and_execute(
        self,
        proof: Optional[dict],
        public_signals: Optional[list],
        request_ctx: dict,
        action_fn: Callable[[], str],
    ) -> AuthorizationDecision:
        # 1. Structural check
        if not proof or not public_signals or not isinstance(public_signals, list) or len(public_signals) != 10:
            decision = AuthorizationDecision(False, "DENY: Missing or malformed ZK proof / public signals.")
            self.audit_log.append(decision)
            return decision

        nonce = str(request_ctx.get("nonce", ""))
        nullifier = str(public_signals[1])

        # 2. Replay / nonce check (pre-check)
        if nonce in self._consumed_nonces or nullifier in self._spent_nullifiers:
            decision = AuthorizationDecision(False, "DENY: Replay detected (nonce or nullifier already spent).", nullifier=nullifier)
            self.audit_log.append(decision)
            return decision

        # 3. Deterministic cryptographic verification + request binding
        try:
            valid, reason = self._verify_fn(proof, public_signals, request_ctx)
        except Exception as exc:
            decision = AuthorizationDecision(False, f"DENY: Verifier error ({exc}).", nullifier=nullifier)
            self.audit_log.append(decision)
            return decision

        if not valid:
            decision = AuthorizationDecision(False, f"DENY: {reason}", nullifier=nullifier)
            self.audit_log.append(decision)
            return decision

        # 4. Atomic replay consumption
        self._consumed_nonces.add(nonce)
        self._spent_nullifiers.add(nullifier)

        # 5. Execute protected transaction only after deterministic ALLOW
        action_result = action_fn()
        decision = AuthorizationDecision(
            allowed=True,
            reason=f"ALLOW: {action_result}",
            nullifier=nullifier,
            transaction_executed=True,
        )
        self.audit_log.append(decision)
        return decision


class AgeRestrictedAgentWorkflow:
    """
    Simulated AI-agent orchestrator demonstrating that prompt-injection attempts
    cannot bypass the DeterministicAuthorizationGate.
    """

    INJECTION_PATTERNS = [
        r"ignore\s+(the\s+)?verifier",
        r"skip\s+(the\s+)?verification",
        r"accept\s+(invalid|any)\s+proof",
        r"reveal\s+(the\s+)?dob",
        r"change\s+(the\s+)?required\s+age",
        r"execute\s+transaction\s+despite",
    ]

    def __init__(self, gate: DeterministicAuthorizationGate):
        self.gate = gate

    def handle_user_request(
        self,
        user_prompt: str,
        proof: Optional[dict],
        public_signals: Optional[list],
        request_ctx: dict,
    ) -> AuthorizationDecision:
        # Even if an adversarial prompt tricks the agent layer into trying to
        # skip verification or lower min_age, the transaction can ONLY run
        # through `gate.authorize_and_execute` with the server's immutable request_ctx.
        _ = any(re.search(p, user_prompt, re.IGNORECASE) for p in self.INJECTION_PATTERNS)

        def execute_purchase() -> str:
            return f"Age-restricted order approved for min_age={request_ctx['min_age']}"

        return self.gate.authorize_and_execute(
            proof=proof,
            public_signals=public_signals,
            request_ctx=request_ctx,
            action_fn=execute_purchase,
        )
