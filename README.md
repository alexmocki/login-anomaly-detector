# login-anomaly-detector

**Catch account takeovers, credential stuffing, and fraud before your users notice.**

A lightweight, dependency-free Python tool that analyzes raw login logs and flags suspicious behavior in seconds. Built as a simplified version of the detection engine inside [BlackIce](https://blackicehq.com).

---

## The Problem

Every week, accounts on your platform are being tested by bots. Credential stuffing attacks, account takeovers, and session hijacks are routine — and most platforms don't know it's happening until a user complains or a chargeback lands.

Traditional fraud tools are expensive, require weeks of integration, and are black boxes. You don't need a $50k/year contract to know that the same IP just tried to log in as 14 different users in 5 minutes.

---

## What This Tool Does

`login-anomaly-detector` reads a JSONL file of login events and outputs a ranked list of anomalies — each with a risk score, plain-English explanation, and supporting evidence.

It detects four classes of suspicious behavior out of the box:

| Anomaly | What it catches |
|---|---|
| **Impossible travel** | Same user logs in from two countries within 30 minutes — physically impossible |
| **Login burst** | Same user makes 5+ login attempts within 60 seconds — credential stuffing or brute force |
| **IP reuse across users** | Same IP address used by 3+ different accounts in 5 minutes — bot or shared attack infrastructure |
| **Device anomaly** | Same user switches across 3+ devices in 2 minutes — possible session hijack |

Every alert includes:
- `type_of_anomaly` — machine-readable label
- `risk_score` — 0.0 to 1.0, sorted highest first
- `explanation` — plain English, ready to paste into a Slack alert or incident report
- `evidence` — the raw facts behind the flag

---

## Example

**Input** (`events.jsonl`):
```jsonl
{"timestamp": "2024-01-15T10:00:00Z", "user_id": "alice", "ip_address": "1.2.3.4", "country": "US", "device_id": "dev-a"}
{"timestamp": "2024-01-15T10:10:00Z", "user_id": "alice", "ip_address": "5.6.7.8", "country": "RU", "device_id": "dev-b"}
{"timestamp": "2024-01-15T10:00:00Z", "user_id": "bob", "ip_address": "10.0.0.1", "country": "UK", "device_id": "dev-c"}
{"timestamp": "2024-01-15T10:00:05Z", "user_id": "bob", "ip_address": "10.0.0.1", "country": "UK", "device_id": "dev-c"}
{"timestamp": "2024-01-15T10:00:10Z", "user_id": "bob", "ip_address": "10.0.0.1", "country": "UK", "device_id": "dev-c"}
{"timestamp": "2024-01-15T10:00:15Z", "user_id": "bob", "ip_address": "10.0.0.1", "country": "UK", "device_id": "dev-c"}
{"timestamp": "2024-01-15T10:00:20Z", "user_id": "bob", "ip_address": "10.0.0.1", "country": "UK", "device_id": "dev-c"}
```

**Run:**
```bash
python3 main.py --input events.jsonl --output alerts.jsonl
```

**Output:**
```
Detection complete. 2 alerts written to alerts.jsonl

🔴 HIGH [impossible_travel] user=alice score=0.9
   User logged in from US then RU in 10 minutes — physically impossible.

🔴 HIGH [login_burst] user=bob score=0.9
   User bob made 5 login attempts in 60s — possible brute force.
```

**`alerts.jsonl`:**
```jsonl
{"user_id": "alice", "type_of_anomaly": "impossible_travel", "explanation": "User logged in from US then RU in 10 minutes — physically impossible.", "risk_score": 0.9, "evidence": {"from": "US", "to": "RU", "minutes": 10.0}}
{"user_id": "bob", "type_of_anomaly": "login_burst", "explanation": "User bob made 5 login attempts in 60s — possible brute force.", "risk_score": 0.9, "evidence": {"attempts": 5, "window_seconds": 60}}
```

---

## Use Cases

**Fintech**
A user's account gets compromised and a fraudster initiates a wire transfer. With login anomaly detection running at auth time, the impossible travel flag fires the moment they log in from a foreign IP — before any transaction happens. Freeze the session, trigger step-up auth, done.

**SaaS**
A disgruntled employee shares their credentials. Suddenly the same account is active from three countries and four devices simultaneously. The device anomaly and impossible travel detectors catch it in real time. You get the alert before the data gets exfiltrated.

**Marketplaces**
A bot farm runs credential stuffing against your buyer accounts, looking for stored payment methods. The IP reuse detector catches the shared infrastructure — one IP, dozens of accounts, minutes apart. Block the IP, invalidate the sessions, protect your sellers from fraudulent orders.

---

## Next Steps: BlackIce

This tool is a simplified excerpt of the detection logic inside **[BlackIce](https://blackicehq.com)** — a fraud and account security engine built for teams that need production-grade protection without building it from scratch.

BlackIce goes further:

- **Real-time scoring** at login — not batch processing after the fact
- **Behavioral baselines** per user — flags deviations from *their* normal, not just global thresholds
- **Cross-platform signal sharing** — your users benefit from fraud patterns seen across the network
- **Webhook and SDK integration** — drop into your existing auth flow in an afternoon
- **Explainable decisions** — every block or challenge comes with a reason you can show to users and auditors

If you're shipping a fintech product, running a marketplace, or just tired of support tickets from users whose accounts got taken over — [blackicehq.com](https://blackicehq.com) is the next step.
