#!/usr/bin/env python3
"""
Tawakkalna Security Analyzer (Demo)

Small standalone module that:
- Parses login events from a JSON/CSV-like structure
- Computes a risk score per login based on:
    * New country / region
    * New device fingerprint
    * Unusual login time
- Prints high-risk events that should trigger step-up verification
  or SOC investigation.

This code is simplified for educational use in CPIT-455.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
from collections import defaultdict
from typing import Iterable, List, Dict, Any


@dataclasses.dataclass
class LoginEvent:
    user_id: str
    timestamp: dt.datetime
    ip_country: str
    device_id: str
    successful: bool

    @staticmethod
    def from_dict(raw: Dict[str, Any]) -> "LoginEvent":
        """
        Safely convert a dictionary into a LoginEvent.
        Any invalid record is raised as ValueError to avoid silent failures.
        """
        try:
            ts = dt.datetime.fromisoformat(raw["timestamp"])
        except Exception as exc:
            raise ValueError(f"Invalid timestamp in record: {raw!r}") from exc

        return LoginEvent(
            user_id=str(raw["user_id"]).strip(),
            timestamp=ts,
            ip_country=str(raw["ip_country"]).strip().upper(),
            device_id=str(raw["device_id"]).strip(),
            successful=bool(raw.get("successful", True)),
        )


@dataclasses.dataclass
class RiskyLogin:
    event: LoginEvent
    score: int
    reasons: List[str]


class LoginRiskEngine:
    """
    Simple in-memory risk engine for login events.

    In a real deployment this logic could be part of a microservice
    that feeds decisions into Tawakkalna's authentication flow
    (e.g., require Nafath / biometric when score >= threshold).
    """

    def __init__(self) -> None:
        # Historical profile per user
        self._known_countries: Dict[str, set] = defaultdict(set)
        self._known_devices: Dict[str, set] = defaultdict(set)

    @staticmethod
    def _is_unusual_hour(ts: dt.datetime) -> bool:
        # Example rule: logins between 02:00–04:59 are considered unusual
        hour = ts.hour
        return 2 <= hour <= 4

    def _update_profiles(self, event: LoginEvent) -> None:
        self._known_countries[event.user_id].add(event.ip_country)
        self._known_devices[event.user_id].add(event.device_id)

    def score_event(self, event: LoginEvent) -> RiskyLogin:
        score = 0
        reasons: List[str] = []

        known_countries = self._known_countries[event.user_id]
        known_devices = self._known_devices[event.user_id]

        if event.successful is False:
            # Failed logins are suspicious but not always critical
            score += 1
            reasons.append("failed_login")

        if known_countries and event.ip_country not in known_countries:
            score += 3
            reasons.append("new_country")

        if known_devices and event.device_id not in known_devices:
            score += 2
            reasons.append("new_device")

        if self._is_unusual_hour(event.timestamp):
            score += 1
            reasons.append("unusual_hour")

        # After scoring, update the profile so future logins are compared against it
        self._update_profiles(event)

        return RiskyLogin(event=event, score=score, reasons=reasons)

    def analyze(self, events: Iterable[LoginEvent], threshold: int = 3) -> List[RiskyLogin]:
        """
        Analyze an iterable of LoginEvent objects and return those
        whose risk score >= threshold.
        """
        high_risk: List[RiskyLogin] = []
        for ev in sorted(events, key=lambda e: e.timestamp):
            risky = self.score_event(ev)
            if risky.score >= threshold:
                high_risk.append(risky)
        return high_risk


def demo() -> None:
    """
    Local demo with synthetic data.

    You can replace the 'raw_events' list with JSON loaded from a file,
    a CSV export, or logs pulled from your backend.
    """
    raw_events = [
        {
            "user_id": "1001",
            "timestamp": "2025-11-30T13:05:00",
            "ip_country": "SA",
            "device_id": "ios-iphone-13",
            "successful": True,
        },
        {
            "user_id": "1001",
            "timestamp": "2025-12-01T02:30:00",
            "ip_country": "RU",
            "device_id": "unknown-desktop",
            "successful": True,
        },
        {
            "user_id": "1002",
            "timestamp": "2025-12-01T02:45:00",
            "ip_country": "SA",
            "device_id": "android-s23",
            "successful": False,
        },
    ]

    events = [LoginEvent.from_dict(r) for r in raw_events]
    engine = LoginRiskEngine()
    high_risk = engine.analyze(events, threshold=3)

    print("High-risk login events:")
    for r in high_risk:
        e = r.event
        print(
            f"user={e.user_id} time={e.timestamp.isoformat()} "
            f"country={e.ip_country} device={e.device_id} "
            f"score={r.score} reasons={','.join(r.reasons)}"
        )


if __name__ == "__main__":
    demo()