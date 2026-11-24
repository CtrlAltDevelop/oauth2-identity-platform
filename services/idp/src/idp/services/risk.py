"""Risk-based sign-in (spec §30 E7): a small, explainable score, not a model.

Signals: a device never seen for this user, and password misses since the last success. A high
score blocks a password-only account (a second factor would already be asked for), tells the
owner, and records why. The numbers are deliberately plain so they can be argued with.
"""

from dataclasses import dataclass

NEW_DEVICE = 35
PER_FAILURE = 10
MAX_FAILURES_COUNTED = 4


@dataclass(frozen=True)
class Risk:
    score: int
    reasons: tuple[str, ...]

    def blocks(self, threshold: int, has_second_factor: bool) -> bool:
        return threshold > 0 and not has_second_factor and self.score >= threshold


def assess(new_device: bool, recent_failures: int) -> Risk:
    score, reasons = 0, []
    if new_device:
        score += NEW_DEVICE
        reasons.append("new_device")
    misses = min(recent_failures, MAX_FAILURES_COUNTED)
    if misses:
        score += PER_FAILURE * misses
        reasons.append(f"failures:{misses}")
    return Risk(score, tuple(reasons))
