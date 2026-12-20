"""Header and clock guards of the webhook verifiers, matching the engine, the Go SDK and the TypeScript SDK."""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import unittest
from typing import ClassVar

from mirabase import (
    parse_billing_alert,
    parse_webhook,
    verify_standard_webhook,
    verify_webhook_signature,
)

BODY = '{"type":"space.changes"}'
TIMESTAMP = "1700000000"
SIGNATURE = hmac.new(b"whsec_test", f"{TIMESTAMP}.{BODY}".encode(), hashlib.sha256).hexdigest()
HEADER = f"t={TIMESTAMP},v1={SIGNATURE}"
NON_FINITE = (math.nan, math.inf, -math.inf)


def verify(**overrides: object) -> bool:
    arguments: dict[str, object] = {"secret": "whsec_test", "header": HEADER, "body": BODY, "now_seconds": 1_700_000_100}
    arguments.update(overrides)
    return verify_webhook_signature(**arguments)  # type: ignore[arg-type]


class MirabaseSignatureGuards(unittest.TestCase):
    def test_a_valid_header_still_verifies(self) -> None:
        self.assertTrue(verify())
        self.assertTrue(verify(header=f" t={TIMESTAMP} , v1={SIGNATURE} "))
        self.assertTrue(verify(header=f"t={TIMESTAMP},v1={'0' * 64},v1={SIGNATURE}"))

    def test_more_than_one_timestamp_is_refused(self) -> None:
        for header in (
            f"t={TIMESTAMP},t={TIMESTAMP},v1={SIGNATURE}",
            f"t={TIMESTAMP},t=1700000001,v1={SIGNATURE}",
            f"t={TIMESTAMP},t=x,v1={SIGNATURE}",
            f"t=1700000001,t={TIMESTAMP},v1={SIGNATURE}",
            f"t={TIMESTAMP},v1={SIGNATURE},t={TIMESTAMP}",
        ):
            self.assertFalse(verify(header=header), header)
            with self.assertRaises(ValueError):
                parse_webhook(secret="whsec_test", header=header, body=BODY, now_seconds=1_700_000_100)

    def test_whitespace_around_the_equals_sign_is_refused(self) -> None:
        for header in (
            f"t ={TIMESTAMP},v1={SIGNATURE}",
            f"t= {TIMESTAMP},v1={SIGNATURE}",
            f"t={TIMESTAMP},v1 ={SIGNATURE}",
            f"t={TIMESTAMP},v1= {SIGNATURE}",
            f"t={TIMESTAMP}=junk,v1={SIGNATURE}",
            f"t={TIMESTAMP},v1={SIGNATURE}=junk",
        ):
            self.assertFalse(verify(header=header), header)

    def test_a_non_finite_tolerance_rejects_an_expired_message(self) -> None:
        for tolerance in (math.nan, math.inf):
            self.assertFalse(verify(now_seconds=1_700_000_999, tolerance_seconds=tolerance), tolerance)
            with self.assertRaises(ValueError):
                parse_webhook(secret="whsec_test", header=HEADER, body=BODY, now_seconds=1_700_000_999, tolerance_seconds=tolerance)  # type: ignore[arg-type]

    def test_a_non_finite_or_negative_tolerance_rejects_a_fresh_message(self) -> None:
        for tolerance in (*NON_FINITE, -1):
            self.assertFalse(verify(now_seconds=1_700_000_000, tolerance_seconds=tolerance), tolerance)

    def test_a_non_finite_clock_rejects_the_message(self) -> None:
        for now in NON_FINITE:
            self.assertFalse(verify(now_seconds=now), now)

    def test_the_tolerance_boundary_is_unchanged(self) -> None:
        self.assertTrue(verify(now_seconds=1_700_000_010, tolerance_seconds=10))
        self.assertFalse(verify(now_seconds=1_700_000_011, tolerance_seconds=10))
        self.assertTrue(verify(now_seconds=1_700_000_000, tolerance_seconds=0))


class StandardWebhookGuards(unittest.TestCase):
    key = bytes([7]) * 32
    secret = "whsec_" + base64.b64encode(key).decode()
    body = '{"type":"billing.alert"}'
    signature = base64.b64encode(hmac.new(key, f"bal_1.{TIMESTAMP}.{body}".encode(), hashlib.sha256).digest()).decode()
    headers: ClassVar[dict[str, str]] = {"webhook-id": "bal_1", "webhook-timestamp": TIMESTAMP, "webhook-signature": f"v1,{signature}"}

    def verify(self, **overrides: object) -> bool:
        arguments: dict[str, object] = {"secret": self.secret, "headers": self.headers, "body": self.body, "now_seconds": 1_700_000_100}
        arguments.update(overrides)
        return verify_standard_webhook(**arguments)  # type: ignore[arg-type]

    def test_a_valid_message_still_verifies(self) -> None:
        self.assertTrue(self.verify())
        self.assertTrue(self.verify(now_seconds=1_700_000_010, tolerance_seconds=10))
        self.assertFalse(self.verify(now_seconds=1_700_000_011, tolerance_seconds=10))

    def test_a_non_finite_tolerance_rejects_an_expired_message(self) -> None:
        for tolerance in (math.nan, math.inf):
            self.assertFalse(self.verify(now_seconds=1_700_000_999, tolerance_seconds=tolerance), tolerance)
            with self.assertRaises(ValueError):
                parse_billing_alert(
                    secret=self.secret, headers=self.headers, body=self.body, now_seconds=1_700_000_999, tolerance_seconds=tolerance  # type: ignore[arg-type]
                )

    def test_a_non_finite_or_negative_tolerance_rejects_a_fresh_message(self) -> None:
        for tolerance in (*NON_FINITE, -1):
            self.assertFalse(self.verify(now_seconds=1_700_000_000, tolerance_seconds=tolerance), tolerance)

    def test_a_non_finite_clock_rejects_the_message(self) -> None:
        for now in NON_FINITE:
            self.assertFalse(self.verify(now_seconds=now), now)


if __name__ == "__main__":
    unittest.main()
