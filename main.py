#!/usr/bin/env python3
"""
login-anomaly-detector
Detects suspicious login behavior from raw logs.
A simplified version of the BlackIce fraud detection engine.
"""
import json
import argparse
from datetime import datetime, timezone
from collections import defaultdict
from typing import List, Dict, Any

# --- Config ---
IMPOSSIBLE_TRAVEL_MINUTES = 30
LOGIN_BURST_WINDOW_SECONDS = 60
LOGIN_BURST_THRESHOLD = 5
IP_REUSE_WINDOW_SECONDS = 300
IP_REUSE_THRESHOLD = 3
DEVICE_ANOMALY_WINDOW_SECONDS = 120
DEVICE_ANOMALY_THRESHOLD = 3

def parse_ts(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()

def load_events(path: str) -> List[Dict]:
    events = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return sorted(events, key=lambda e: parse_ts(e["timestamp"]))

def detect_impossible_travel(events: List[Dict]) -> List[Dict]:
    alerts = []
    by_user = defaultdict(list)
    for e in events:
        by_user[e["user_id"]].append(e)
    for user_id, evts in by_user.items():
        for i in range(1, len(evts)):
            prev, cur = evts[i-1], evts[i]
            if prev.get("country") and cur.get("country"):
                if prev["country"] != cur["country"]:
                    dt = parse_ts(cur["timestamp"]) - parse_ts(prev["timestamp"])
                    if dt < IMPOSSIBLE_TRAVEL_MINUTES * 60:
                        alerts.append({
                            "user_id": user_id,
                            "type_of_anomaly": "impossible_travel",
                            "explanation": f"User logged in from {prev['country']} then {cur['country']} in {int(dt/60)} minutes — physically impossible.",
                            "risk_score": round(min(1.0, 1.0 - (dt / (IMPOSSIBLE_TRAVEL_MINUTES * 60)) * 0.3), 2),
                            "evidence": {"from": prev["country"], "to": cur["country"], "minutes": round(dt/60, 1)}
                        })
    return alerts

def detect_ip_reuse(events: List[Dict]) -> List[Dict]:
    alerts = []
    ip_users = defaultdict(list)
    for e in events:
        ip_users[e["ip_address"]].append((parse_ts(e["timestamp"]), e["user_id"]))
    for ip, entries in ip_users.items():
        entries.sort()
        for i, (ts, uid) in enumerate(entries):
            window = [u for t, u in entries if abs(t - ts) <= IP_REUSE_WINDOW_SECONDS]
            unique = set(window)
            if len(unique) >= IP_REUSE_THRESHOLD:
                alerts.append({
                    "user_id": "multiple",
                    "type_of_anomaly": "ip_reuse_across_users",
                    "explanation": f"IP {ip} used by {len(unique)} different accounts in {IP_REUSE_WINDOW_SECONDS}s window — possible shared infrastructure or bot.",
                    "risk_score": round(min(1.0, 0.5 + len(unique) * 0.1), 2),
                    "evidence": {"ip": ip, "user_count": len(unique), "users": list(unique)[:5]}
                })
                break
    return alerts

def detect_login_burst(events: List[Dict]) -> List[Dict]:
    alerts = []
    by_user = defaultdict(list)
    by_ip = defaultdict(list)
    for e in events:
        ts = parse_ts(e["timestamp"])
        by_user[e["user_id"]].append(ts)
        by_ip[e["ip_address"]].append((ts, e["user_id"]))
    for user_id, timestamps in by_user.items():
        timestamps.sort()
        for i, ts in enumerate(timestamps):
            window = [t for t in timestamps if t - ts <= LOGIN_BURST_WINDOW_SECONDS]
            if len(window) >= LOGIN_BURST_THRESHOLD:
                alerts.append({
                    "user_id": user_id,
                    "type_of_anomaly": "login_burst",
                    "explanation": f"User {user_id} made {len(window)} login attempts in {LOGIN_BURST_WINDOW_SECONDS}s — possible brute force.",
                    "risk_score": round(min(1.0, 0.4 + len(window) * 0.1), 2),
                    "evidence": {"attempts": len(window), "window_seconds": LOGIN_BURST_WINDOW_SECONDS}
                })
                break
    return alerts

def detect_device_anomaly(events: List[Dict]) -> List[Dict]:
    alerts = []
    by_user = defaultdict(list)
    for e in events:
        if e.get("device_id"):
            by_user[e["user_id"]].append((parse_ts(e["timestamp"]), e["device_id"]))
    for user_id, entries in by_user.items():
        entries.sort()
        for i, (ts, dev) in enumerate(entries):
            window_devs = [d for t, d in entries if abs(t - ts) <= DEVICE_ANOMALY_WINDOW_SECONDS]
            unique_devs = set(window_devs)
            if len(unique_devs) >= DEVICE_ANOMALY_THRESHOLD:
                alerts.append({
                    "user_id": user_id,
                    "type_of_anomaly": "device_anomaly",
                    "explanation": f"User {user_id} logged in from {len(unique_devs)} different devices in {DEVICE_ANOMALY_WINDOW_SECONDS}s — possible session hijack.",
                    "risk_score": round(min(1.0, 0.5 + len(unique_devs) * 0.1), 2),
                    "evidence": {"device_count": len(unique_devs), "devices": list(unique_devs)}
                })
                break
    return alerts

def run(input_path: str, output_path: str):
    print(f"Loading events from {input_path}...")
    events = load_events(input_path)
    print(f"Loaded {len(events)} events.")

    all_alerts = []
    all_alerts.extend(detect_impossible_travel(events))
    all_alerts.extend(detect_ip_reuse(events))
    all_alerts.extend(detect_login_burst(events))
    all_alerts.extend(detect_device_anomaly(events))

    all_alerts.sort(key=lambda a: a["risk_score"], reverse=True)

    with open(output_path, "w") as f:
        for alert in all_alerts:
            f.write(json.dumps(alert) + "\n")

    print(f"\nDetection complete. {len(all_alerts)} alerts written to {output_path}\n")
    for a in all_alerts:
        severity = "🔴 HIGH" if a["risk_score"] >= 0.7 else "🟡 MEDIUM" if a["risk_score"] >= 0.4 else "🟢 LOW"
        print(f"{severity} [{a['type_of_anomaly']}] user={a['user_id']} score={a['risk_score']}")
        print(f"   {a['explanation']}\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Detect suspicious login behavior from raw logs.")
    parser.add_argument("--input", required=True, help="Path to input JSONL file")
    parser.add_argument("--output", default="alerts.jsonl", help="Path to output alerts JSONL")
    args = parser.parse_args()
    run(args.input, args.output)
