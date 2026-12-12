"""Evaluate bounded authorization observations; caller owns observer trust."""
from collections.abc import Mapping


def evaluate(expected_status, expected_changes, expected_keys, status, before, after):
    """Return a verdict without treating missing state as proof of isolation."""
    def result(verdict, reason, changed=None):
        return {"verdict": verdict, "reason": reason, "changes": changed}

    if (type(expected_status) is not int or not 100 <= expected_status <= 599
            or not isinstance(expected_keys, (list, tuple)) or not expected_keys
            or any(not isinstance(k, str) or not k for k in expected_keys)
            or len(set(expected_keys)) != len(expected_keys)
            or not isinstance(expected_changes, Mapping)
            or any(k not in expected_keys or type(v) is not int
                   for k, v in expected_changes.items())):
        return result("INDETERMINATE", "invalid_contract")
    if expected_status in (401, 403) and any(expected_changes.values()):
        return result("INDETERMINATE", "denial_contract_permits_effect")
    if type(status) is not int or not 100 <= status <= 599:
        return result("INDETERMINATE", "missing_response")
    if status != expected_status:
        return result("VIOLATION", "unexpected_status")
    if not isinstance(before, Mapping) or not isinstance(after, Mapping):
        return result("INDETERMINATE", "missing_observation")
    keys = set(expected_keys)
    if set(before) != keys or set(after) != keys:
        return result("INDETERMINATE", "scope_not_established")
    if any(type(v) is not int for v in (*before.values(), *after.values())):
        return result("INDETERMINATE", "invalid_observation")
    changes = {k: after[k] - before[k] for k in sorted(keys)}
    if any(changes[k] != expected_changes.get(k, 0) for k in keys):
        return result("VIOLATION", "unexpected_state_effect", changes)
    return result("CONSISTENT", "bounded_contract_observed", changes)
