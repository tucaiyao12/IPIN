#!/usr/bin/env python3
"""IPIN adaptive heartbeat policy (stdlib only, no GUI). PARTIAL / experimental.

Goal: keep the node reachable without waking the radio every 30 s all day.

States and nominal intervals (seconds):
  charging_active  15   plugged in and in use: power is free, stay responsive
  charging_idle    30   plugged in, screen off
  active           30   on battery, screen on / recently used (60 if low battery)
  idle            120   screen off for a while, not yet long-locked
  locked          300   screen off long / stationary: sparsest, still beating

Hysteresis (anti-flap), asymmetric on purpose:
  * Moving to a DENSER interval (user picked the phone up, charger plugged
    in) applies immediately -- responsiveness first.
  * Moving to a SPARSER interval requires the raw target state to persist
    for `sparse_dwell_s` (default 45 s) AND the duration thresholds below
    (screen off >= 60 s for idle, >= 600 s for locked). Brief screen
    on/off flapping therefore never drops the node into a sparse state,
    and brief wake-ups do not bounce it back and forth.

Keep-alive cap: a 300 s gap can exceed some NAT / carrier mapping
timeouts. If the transport needs NAT keep-alive, pass `nat_timeout_s`;
the effective interval is then capped at 80% of it. Default None means
"transport/server tolerates the nominal interval" -- that assumption is
UNVERIFIED on real mobile networks (no real-device test in this batch).

This module only decides intervals and reconnect backoff. It does not
read real battery/screen state; the platform shell must feed Observation
values in (Android/iOS wiring is not done here, PARTIAL).
"""
from dataclasses import dataclass, field

INTERVALS = {
    "charging_active": 15,
    "charging_idle": 30,
    "active": 30,
    "active_low_battery": 60,
    "idle": 120,
    "locked": 300,
}
FIXED_BASELINE_S = 30


@dataclass
class Observation:
    charging: bool = False
    screen_on: bool = False
    seconds_since_activity: float = 0.0   # last user interaction
    seconds_screen_off: float = 0.0       # 0 while screen is on
    battery_pct: float = None             # None = unknown
    stationary: bool = False              # no motion for a long while


def raw_state(obs: Observation) -> str:
    """Instantaneous target state, before hysteresis."""
    low = (obs.battery_pct is not None and obs.battery_pct <= 20
           and not obs.charging)
    if obs.charging:
        if obs.screen_on or obs.seconds_since_activity < 120:
            return "charging_active"
        return "charging_idle"
    if obs.screen_on or obs.seconds_since_activity < 60:
        return "active_low_battery" if low else "active"
    if obs.seconds_screen_off >= 600 or (obs.stationary
                                         and obs.seconds_screen_off >= 300):
        return "locked"
    if obs.seconds_screen_off >= 60:
        return "idle"
    # Screen just went off (<60 s): stay responsive, hysteresis dwell
    # plus this threshold keep brief screen-off blips from going sparse.
    return "active_low_battery" if low else "active"


@dataclass
class AdaptiveHeartbeat:
    sparse_dwell_s: float = 45.0
    nat_timeout_s: float = None
    state: str = "active"
    transitions: int = 0
    _candidate: str = field(default=None, repr=False)
    _candidate_since: float = field(default=0.0, repr=False)
    _primed: bool = field(default=False, repr=False)

    def prime(self, obs: Observation):
        """Adopt the first observed state at boot (no dwell: there is no
        previous state to flap against). Later switches use hysteresis."""
        if not self._primed:
            self.state = raw_state(obs)
            self._primed = True
        return self.state, self.interval

    def interval_for(self, state: str) -> float:
        iv = float(INTERVALS[state])
        if self.nat_timeout_s:
            iv = min(iv, 0.8 * self.nat_timeout_s)
        return iv

    @property
    def interval(self) -> float:
        return self.interval_for(self.state)

    def update(self, obs: Observation, now_mono: float):
        """Feed one observation; returns (state, effective_interval_s)."""
        target = raw_state(obs)
        if target == self.state:
            self._candidate = None
            return self.state, self.interval
        denser = INTERVALS[target] < INTERVALS[self.state]
        if denser:
            self._switch(target)
        else:
            # Sparser: require the candidate to persist for the dwell.
            if self._candidate != target:
                self._candidate = target
                self._candidate_since = now_mono
            elif now_mono - self._candidate_since >= self.sparse_dwell_s:
                self._switch(target)
        return self.state, self.interval

    def _switch(self, target: str):
        self.state = target
        self.transitions += 1
        self._candidate = None


def reconnect_backoff_s(attempt: int, base_s: float = 0.5,
                        cap_s: float = 60.0) -> float:
    """Exponential reconnect backoff, capped. Deterministic (no jitter)
    so behaviour is testable; shells may add jitter on top. The cap is
    what bounds worst-case recovery time after a disconnect."""
    if attempt < 0:
        raise ValueError("attempt must be >= 0")
    return min(cap_s, base_s * (2 ** attempt))


# ---------------------------------------------------------------- estimate
# Scenario = {state: hours per day}. Counts are arithmetic, not measured.
SCENARIOS = {
    "typical": {"charging_active": 2, "active": 6, "idle": 4, "locked": 12},
    "mostly_locked": {"active": 2, "idle": 2, "locked": 20},
    "heavy_use": {"charging_active": 4, "active": 10, "idle": 2, "locked": 8},
}


def estimate(scenario: dict, assumed_joules_per_heartbeat=(0.5, 1.0, 2.0)):
    """Heartbeats/day vs fixed 30 s, plus an ILLUSTRATIVE energy range.

    The joules-per-heartbeat figures are assumptions for scale only
    (radio wake + tail energy varies hugely by radio/network); they are
    NOT measured on any real device. Treat counts as exact arithmetic
    for the stated scenario and energy as order-of-magnitude only.
    """
    hours = sum(scenario.values())
    if abs(hours - 24) > 1e-9:
        raise ValueError(f"scenario must sum to 24 h, got {hours}")
    adaptive = sum(h * 3600 / INTERVALS[s] for s, h in scenario.items())
    fixed = 24 * 3600 / FIXED_BASELINE_S
    saved = fixed - adaptive
    return {
        "scenario_hours": dict(scenario),
        "fixed_30s_per_day": fixed,
        "adaptive_per_day": adaptive,
        "saved_per_day": saved,
        "reduction_pct": round(100.0 * saved / fixed, 1),
        "assumed_joules_per_heartbeat": list(assumed_joules_per_heartbeat),
        "illustrative_saved_wh_per_day": [
            round(saved * j / 3600.0, 3) for j in assumed_joules_per_heartbeat],
        "note": "counts = arithmetic for stated scenario; energy = "
                "assumption-based estimate, NOT real-device measurement",
    }


def estimate_all():
    return {name: estimate(sc) for name, sc in SCENARIOS.items()}


if __name__ == "__main__":
    import json
    print(json.dumps(estimate_all(), indent=2))
