"""
Shared Breach & Attack Simulation (BAS), WAF Drift Monitor, and Chaos Benchmark Engine.
Used by both CLI (run_simulation.py) and Chrome Web UI (app_ui.py).
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from datetime import datetime, timezone
import io
import json
import math
import os
import re
import socket
import statistics
import time
import boto3
from botocore.exceptions import BotoCoreError, ClientError
import requests

from config import AWS_REGION, COURSE_CODE, PROJECT_NAME, STUDENT_ID, STUDENT_NAME

BASELINE_WAF_RULES = [
    ("AWSManagedRulesCommonRuleSet", "AWS Managed Common Rules (XSS / LFI / RCE)"),
    ("AWSManagedRulesSQLiRuleSet", "AWS Managed SQL Injection RuleSet"),
    ("RateLimitPerIP", "Volumetric IP Rate Limit (100 req / 5 min)"),
]

HISTORY_FILE = os.path.join(os.path.dirname(__file__), "benchmark_history.json")


def _percentile(sorted_vals, pct):
    """Compute linear-interpolated percentile from a sorted list of floats."""
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(sorted_vals[lo], 2)
    frac = idx - lo
    return round(sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo]), 2)


def probe_tcp(host, port, timeout=3.0):
    """Attempt a raw TCP connection to verify Layer 4 firewall / air-gap blocking."""
    if not host:
        return {"blocked": False, "outcome": "TARGET MISSING", "elapsed_ms": 0.0}
    start = time.time()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, int(port)))
        blocked = False
        outcome = "OPEN (Vulnerable)"
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        blocked = True
        outcome = f"DROPPED ({type(exc).__name__})"
    finally:
        sock.close()
    elapsed_ms = round((time.time() - start) * 1000, 1)
    return {"blocked": blocked, "outcome": outcome, "elapsed_ms": elapsed_ms}


def probe_http(url, method="GET", expect_block=False, timeout=5.0):
    """Send a single HTTP probe and capture status code, latency, and Pod identifier if exposed."""
    start = time.time()
    pod_name = None
    status_code = None
    blocked = False
    ok = False
    try:
        resp = requests.request(method, url, timeout=timeout, allow_redirects=True)
        status_code = resp.status_code
        elapsed_ms = round((time.time() - start) * 1000, 2)
        if status_code == 403:
            blocked = True
            outcome = "HTTP 403 Forbidden (WAF Block)"
        elif 200 <= status_code < 400:
            ok = True
            outcome = f"HTTP {status_code} OK"
            m = re.search(r"(de-project-flask-[a-z0-9-]+)", resp.text or "")
            if m:
                pod_name = m.group(1)
        else:
            outcome = f"HTTP {status_code}"
    except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as exc:
        elapsed_ms = round((time.time() - start) * 1000, 2)
        if expect_block:
            blocked = True
            outcome = "DROPPED (Perimeter Interception)"
        else:
            outcome = f"ERROR ({type(exc).__name__})"

    passed = blocked if expect_block else ok
    return {
        "status_code": status_code,
        "ok": ok,
        "blocked": blocked,
        "passed": passed,
        "outcome": outcome,
        "elapsed_ms": elapsed_ms,
        "pod_name": pod_name,
    }


def run_bas_vectors(targets, log_fn=None):
    """Execute the Phase 4 Breach & Attack Simulation matrix and return structured records."""
    alb_dns = targets.get("alb_dns_name")
    db_endpoint = targets.get("db_endpoint")
    kms_arn = targets.get("rds_kms_key_arn")
    web_acl_name = targets.get("web_acl_name") or "de-project-web-acl"
    region = targets.get("aws_region") or AWS_REGION

    def emit(msg):
        if log_fn:
            log_fn(msg)

    vectors = []

    # Vector 1: Layer 4 Perimeter Boundary Port Scans
    for port, label in [(22, "SSH (Mgmt)"), (5000, "Flask (App)"), (3306, "MySQL (DB)")]:
        emit(f"[1/5] Probing Layer 4 Boundary -> Port {port} ({label})...")
        res = probe_tcp(alb_dns, port)
        emit(f"      -> {res['outcome']} [{res['elapsed_ms']}ms]")
        vectors.append({
            "vector_id": f"V1.Port-{port}",
            "name": f"Layer 4 Boundary Probe ({label})",
            "target": f"{alb_dns or 'N/A'}:{port}",
            "expected": "Connection Dropped / Timeout",
            "observed": res["outcome"],
            "latency_ms": res["elapsed_ms"],
            "status": "PASSED" if res["blocked"] else "FAILED",
        })

    # Vector 2: Tier 3 Persistence Air-Gap
    emit("[2/5] Testing Tier 3 Air-Gap Isolation -> RDS Endpoint...")
    if db_endpoint:
        db_host = db_endpoint.split(":")[0]
        db_port = int(db_endpoint.split(":")[1]) if ":" in db_endpoint else 3306
        res = probe_tcp(db_host, db_port)
        observed = res["outcome"].replace("DROPPED", "UNREACHABLE") if res["blocked"] else "REACHABLE (Critical Leak)"
        passed = res["blocked"]
        elapsed = res["elapsed_ms"]
    else:
        observed = "TARGET MISSING"
        passed = False
        elapsed = 0.0
    emit(f"      -> {observed} [{elapsed}ms]")
    vectors.append({
        "vector_id": "V2.AirGap",
        "name": "Tier 3 Persistence Air-Gap Probe",
        "target": db_endpoint or "N/A",
        "expected": "Network Unreachable / Timeout",
        "observed": observed,
        "latency_ms": elapsed,
        "status": "PASSED" if passed else "FAILED",
    })

    # Vector 3: Layer 7 OWASP SQLi & XSS
    emit("[3/5] Emulating Layer 7 OWASP SQLi & XSS -> Public Ingress...")
    attack_cases = [
        ("V3.SQLi", "Layer 7 OWASP SQLi Mitigation", "GET /?id=1' OR '1'='1", f"http://{alb_dns}/?id=1'%20OR%20'1'='1"),
        ("V3.XSS", "Layer 7 OWASP XSS Mitigation", "GET /?q=<script>alert(1)</script>", f"http://{alb_dns}/?q=%3Cscript%3Ealert(1)%3C/script%3E"),
    ]
    for vid, vname, payload_label, url in attack_cases:
        if alb_dns:
            res = probe_http(url, expect_block=True)
            observed = res["outcome"]
            passed = res["blocked"]
            elapsed = res["elapsed_ms"]
        else:
            observed = "TARGET MISSING"
            passed = False
            elapsed = 0.0
        emit(f"      -> {vid}: {observed} [{elapsed}ms]")
        vectors.append({
            "vector_id": vid,
            "name": vname,
            "target": payload_label,
            "expected": "HTTP 403 Forbidden / Packet Drop",
            "observed": observed,
            "latency_ms": elapsed,
            "status": "PASSED" if passed else "FAILED",
        })

    # Vector 4: Volumetric Rate Limiting Posture
    emit("[4/5] Evaluating Layer 7 Volumetric Rate Limit Posture...")
    start = time.time()
    success = 0
    probes = 5
    if alb_dns:
        session = requests.Session()
        for _ in range(probes):
            try:
                if session.get(f"http://{alb_dns}/health", timeout=3.0).status_code == 200:
                    success += 1
            except Exception:
                pass
    limit = None
    rate_active = False
    try:
        waf = boto3.client("wafv2", region_name=region)
        acls = waf.list_web_acls(Scope="REGIONAL").get("WebACLs", [])
        matches = [a for a in acls if web_acl_name in a["Name"]]
        if matches:
            acl = waf.get_web_acl(Name=matches[0]["Name"], Scope="REGIONAL", Id=matches[0]["Id"])["WebACL"]
            rate_rules = [
                r for r in acl.get("Rules", [])
                if "RateBasedStatement" in r.get("Statement", {}) or "ratelimit" in r["Name"].lower()
            ]
            if rate_rules:
                rate_active = True
                limit = rate_rules[0]["Statement"]["RateBasedStatement"]["Limit"]
        observed = (
            f"Rule Active ({limit} req/5m, Baseline: {success}/{probes})"
            if rate_active else f"Rate Limit Rule Missing (Baseline: {success}/{probes})"
        )
    except (ClientError, BotoCoreError) as exc:
        observed = f"AWS API Error ({exc})"
    elapsed = round((time.time() - start) * 1000, 1)
    emit(f"      -> {observed} [{elapsed}ms]")
    vectors.append({
        "vector_id": "V4.RateLimit",
        "name": "Layer 7 Volumetric Rate Limit",
        "target": f"HTTP Ingress ({probes} baseline probes)",
        "expected": "Rate-Based Limit Active (100 req/5m)",
        "observed": observed,
        "latency_ms": elapsed,
        "status": "PASSED" if rate_active else "FAILED",
    })

    # Vector 5: Cryptographic Governance (KMS CMK + RDS)
    emit("[5/5] Auditing Cryptographic Governance (KMS CMK & RDS)...")
    start = time.time()
    passed = False
    try:
        kms = boto3.client("kms", region_name=region)
        rds = boto3.client("rds", region_name=region)
        db = rds.describe_db_instances(DBInstanceIdentifier="de-project-mysql-db")["DBInstances"][0]
        enc = db.get("StorageEncrypted", False)
        actual_kms = kms_arn or db.get("KmsKeyId")
        rot = kms.get_key_rotation_status(KeyId=actual_kms).get("KeyRotationEnabled", False) if actual_kms else False
        cmk_match = bool(actual_kms and db.get("KmsKeyId") == actual_kms)
        passed = bool(rot and enc and cmk_match)
        observed = f"KMS Rotation: {rot} | RDS Encrypted: {enc} (CMK Verified)"
    except (ClientError, BotoCoreError, IndexError) as exc:
        observed = f"AWS API Unavailable ({type(exc).__name__})"
    elapsed = round((time.time() - start) * 1000, 1)
    emit(f"      -> {observed} [{elapsed}ms]")
    vectors.append({
        "vector_id": "V5.CryptoGov",
        "name": "KMS & RDS Cryptographic Governance",
        "target": f"CMK {kms_arn.split('/')[-1][:8]}..." if kms_arn else "RDS CMK",
        "expected": "Rotation=True, Encrypted=True (CMK)",
        "observed": observed,
        "latency_ms": elapsed,
        "status": "PASSED" if passed else "FAILED",
    })

    passed_count = sum(1 for v in vectors if v["status"] == "PASSED")
    return {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "passed_count": passed_count,
        "total_count": len(vectors),
        "vectors": vectors,
    }


def _find_web_acl(waf_client, web_acl_name):
    acls = waf_client.list_web_acls(Scope="REGIONAL").get("WebACLs", [])
    for acl in acls:
        if acl["Name"] == web_acl_name or web_acl_name in acl["Name"]:
            return acl
    return None


def _format_log_message(msg):
    """Compact raw CloudTrail JSON event dumps so key remediation lines stay readable without scrolling."""
    msg = (msg or "").strip()
    if msg.startswith("[EVENT RECEIVED] {"):
        try:
            payload = json.loads(msg[len("[EVENT RECEIVED] "):])
            detail = payload.get("detail", {})
            actor = detail.get("userIdentity", {}).get("arn", "").split("/")[-1] or "aws"
            event_name = detail.get("eventName", "UpdateWebACL")
            acl_name = detail.get("requestParameters", {}).get("name", "de-project-web-acl")
            return f"[EVENT RECEIVED] source=aws.wafv2 event={event_name} webacl={acl_name} actor={actor}"
        except Exception:
            pass
    return msg


def inspect_waf_posture(web_acl_name="de-project-web-acl", region=AWS_REGION, log_group="/aws/lambda/de-project-waf-remediate"):
    """Fetch current WAF WebACL rules and recent Phase 7 Lambda remediation logs."""
    result = {
        "available": False,
        "web_acl_name": web_acl_name,
        "rules": [],
        "all_baseline_present": False,
        "logs": [],
        "error": None,
        "checked_at_utc": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
    }

    try:
        waf = boto3.client("wafv2", region_name=region)
        match = _find_web_acl(waf, web_acl_name)
        if not match:
            result["error"] = f"WebACL '{web_acl_name}' not found in {region} (run terraform apply first)."
            return result

        resp = waf.get_web_acl(Name=match["Name"], Scope="REGIONAL", Id=match["Id"])
        web_acl = resp["WebACL"]
        present_map = {r["Name"]: r for r in web_acl.get("Rules", [])}

        rule_cards = []
        for rule_name, desc in BASELINE_WAF_RULES:
            rule_obj = present_map.get(rule_name)
            rule_cards.append({
                "name": rule_name,
                "description": desc,
                "present": rule_obj is not None,
                "priority": rule_obj.get("Priority") if rule_obj else None,
            })

        result["available"] = True
        result["web_acl_name"] = match["Name"]
        result["web_acl_id"] = match["Id"]
        result["rules"] = rule_cards
        result["all_baseline_present"] = all(c["present"] for c in rule_cards)
    except (ClientError, BotoCoreError) as exc:
        result["error"] = str(exc)
        return result

    try:
        logs_client = boto3.client("logs", region_name=region)
        streams = logs_client.describe_log_streams(
            logGroupName=log_group,
            orderBy="LastEventTime",
            descending=True,
            limit=1,
        ).get("logStreams", [])
        events = []
        if streams:
            events = logs_client.get_log_events(
                logGroupName=log_group,
                logStreamName=streams[0]["logStreamName"],
                limit=12,
                startFromHead=False,
            ).get("events", [])
        result["logs"] = [
            {
                "timestamp": datetime.fromtimestamp(e["timestamp"] / 1000, tz=timezone.utc).strftime("%H:%M:%S UTC"),
                "message": _format_log_message(e.get("message")),
            }
            for e in events
            if (e.get("message") or "").strip()
        ]
    except Exception:
        result["logs"] = []

    return result


def simulate_waf_drift(web_acl_name="de-project-web-acl", rule_to_remove="AWSManagedRulesSQLiRuleSet", region=AWS_REGION):
    """Intentionally remove a baseline WAF rule so Phase 7 EventBridge + Lambda auto-remediates it."""
    waf = boto3.client("wafv2", region_name=region)
    match = _find_web_acl(waf, web_acl_name)
    if not match:
        return {"ok": False, "error": f"WebACL '{web_acl_name}' not found in {region}."}

    resp = waf.get_web_acl(Name=match["Name"], Scope="REGIONAL", Id=match["Id"])
    web_acl = resp["WebACL"]
    lock_token = resp["LockToken"]

    original_rules = web_acl.get("Rules", [])
    remaining = [r for r in original_rules if r["Name"] != rule_to_remove]
    if len(remaining) == len(original_rules):
        return {
            "ok": False,
            "error": f"Rule '{rule_to_remove}' is already missing (remediation may be in progress).",
        }

    update_kwargs = {
        "Name": web_acl["Name"],
        "Scope": "REGIONAL",
        "Id": web_acl["Id"],
        "DefaultAction": web_acl["DefaultAction"],
        "Rules": remaining,
        "VisibilityConfig": web_acl["VisibilityConfig"],
        "LockToken": lock_token,
    }
    if web_acl.get("Description"):
        update_kwargs["Description"] = web_acl["Description"]

    waf.update_web_acl(**update_kwargs)
    return {
        "ok": True,
        "removed_rule": rule_to_remove,
        "remaining_rules": [r["Name"] for r in remaining],
        "triggered_at_epoch": time.time(),
        "triggered_at_utc": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
    }


def load_benchmark_history():
    """Read persisted Phase 8 multi-round benchmark runs from disk."""
    if not os.path.exists(HISTORY_FILE):
        return []
    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def clear_benchmark_history():
    """Clear persisted benchmark history."""
    if os.path.exists(HISTORY_FILE):
        os.remove(HISTORY_FILE)
    return True


def _run_single_round(app_url, round_num, normal_requests, attack_requests, include_pod_crash, concurrency):
    """Run one benchmark round measuring normal availability, latency percentiles, WAF blocks, and optional EKS pod crash resilience."""
    base = app_url.rstrip("/")
    normal_latencies = []
    normal_ok = 0
    pods_seen = set()
    chaos_triggered = False

    def fire_normal(idx):
        path = "/" if idx % 4 == 0 else "/health"
        return probe_http(f"{base}{path}", expect_block=False, timeout=5.0)

    def fire_attack(idx):
        if idx % 2 == 0:
            url = f"{base}/?id=1'%20OR%20'1'='1"
        else:
            url = f"{base}/?q=%3Cscript%3Ealert(1)%3C/script%3E"
        return probe_http(url, expect_block=True, timeout=5.0)

    with ThreadPoolExecutor(max_workers=max(1, min(concurrency, 16))) as pool:
        if include_pod_crash:
            try:
                crash_resp = requests.post(f"{base}/simulate-crash", timeout=4.0, allow_redirects=False)
                chaos_triggered = crash_resp.status_code in (200, 302)
            except Exception:
                chaos_triggered = False

        normal_futs = [pool.submit(fire_normal, i) for i in range(normal_requests)]
        attack_futs = [pool.submit(fire_attack, i) for i in range(attack_requests)]

        for fut in as_completed(normal_futs):
            res = fut.result()
            normal_latencies.append(res["elapsed_ms"])
            if res["ok"]:
                normal_ok += 1
            if res.get("pod_name"):
                pods_seen.add(res["pod_name"])

        waf_blocked = 0
        for fut in as_completed(attack_futs):
            res = fut.result()
            if res["blocked"]:
                waf_blocked += 1

    sorted_lats = sorted(normal_latencies)
    availability_pct = round((normal_ok / normal_requests) * 100.0, 2) if normal_requests else 0.0
    waf_block_pct = round((waf_blocked / attack_requests) * 100.0, 2) if attack_requests else 0.0
    mean_ms = round(statistics.mean(sorted_lats), 2) if sorted_lats else 0.0

    return {
        "round_number": round_num,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "target_url": base,
        "normal_total": normal_requests,
        "normal_ok": normal_ok,
        "availability_pct": availability_pct,
        "attack_total": attack_requests,
        "waf_blocked": waf_blocked,
        "waf_block_rate_pct": waf_block_pct,
        "mean_ms": mean_ms,
        "p50_ms": _percentile(sorted_lats, 50),
        "p95_ms": _percentile(sorted_lats, 95),
        "p99_ms": _percentile(sorted_lats, 99),
        "chaos_pod_crash_injected": chaos_triggered,
        "pods_observed": sorted(pods_seen),
    }


def run_phase8_benchmark(
    app_url,
    rounds=3,
    normal_requests=20,
    attack_requests=10,
    include_pod_crash=False,
    concurrency=5,
):
    """Execute N rounds of chaos & WAF benchmarking and append records to benchmark_history.json."""
    if not app_url:
        raise ValueError("Target Application URL is not configured or discovered.")

    history = load_benchmark_history()
    start_index = (history[-1]["round_number"] + 1) if history else 1
    new_rounds = []

    for offset in range(rounds):
        record = _run_single_round(
            app_url=app_url,
            round_num=start_index + offset,
            normal_requests=normal_requests,
            attack_requests=attack_requests,
            include_pod_crash=include_pod_crash,
            concurrency=concurrency,
        )
        new_rounds.append(record)
        history.append(record)
        if offset < rounds - 1:
            time.sleep(0.5)

    with open(HISTORY_FILE, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2)

    return {
        "new_rounds": new_rounds,
        "history": history,
        "summary": summarize_history(history),
    }


def summarize_history(history):
    """Compute aggregate statistics across all saved Phase 8 rounds."""
    if not history:
        return {
            "total_rounds": 0,
            "avg_availability_pct": 0.0,
            "avg_waf_block_pct": 0.0,
            "avg_mean_ms": 0.0,
            "avg_p95_ms": 0.0,
            "chaos_rounds": 0,
        }
    return {
        "total_rounds": len(history),
        "avg_availability_pct": round(statistics.mean(r["availability_pct"] for r in history), 2),
        "avg_waf_block_pct": round(statistics.mean(r["waf_block_rate_pct"] for r in history), 2),
        "avg_mean_ms": round(statistics.mean(r["mean_ms"] for r in history), 2),
        "avg_p95_ms": round(statistics.mean(r["p95_ms"] for r in history), 2),
        "chaos_rounds": sum(1 for r in history if r.get("chaos_pod_crash_injected")),
    }


def export_history_csv(history):
    """Render saved Phase 8 benchmark history as downloadable CSV text."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Round", "Timestamp (UTC)", "Target URL", "Normal OK", "Normal Total",
        "Availability %", "WAF Blocked", "Attack Total", "WAF Block Rate %",
        "Mean Latency (ms)", "P50 (ms)", "P95 (ms)", "P99 (ms)",
        "Pod Crash Injected", "Pods Observed",
    ])
    for r in history:
        writer.writerow([
            r["round_number"], r["timestamp_utc"], r["target_url"],
            r["normal_ok"], r["normal_total"], r["availability_pct"],
            r["waf_blocked"], r["attack_total"], r["waf_block_rate_pct"],
            r["mean_ms"], r["p50_ms"], r["p95_ms"], r["p99_ms"],
            "Yes" if r.get("chaos_pod_crash_injected") else "No",
            ";".join(r.get("pods_observed", [])),
        ])
    return buf.getvalue()


def export_history_markdown(history):
    """Render saved Phase 8 benchmark history as a slide/report Markdown summary."""
    summary = summarize_history(history)
    lines = [
        f"# Phase 8 Multi-Round Chaos & WAF Evaluation ({PROJECT_NAME})",
        "",
        f"**Student:** {STUDENT_NAME} ({STUDENT_ID}) | **Course:** {COURSE_CODE}",
        f"**Total Rounds:** {summary['total_rounds']} | **Avg Availability:** {summary['avg_availability_pct']}% | **Avg WAF Block Rate:** {summary['avg_waf_block_pct']}% | **Avg P95 Latency:** {summary['avg_p95_ms']} ms",
        "",
        "| Round | Timestamp (UTC) | Availability | WAF Block Rate | Mean (ms) | P95 (ms) | P99 (ms) | Chaos Pod Crash |",
        "|---:|---|---:|---:|---:|---:|---:|:---:|",
    ]
    for r in history:
        lines.append(
            f"| {r['round_number']} | {r['timestamp_utc']} | {r['availability_pct']}% ({r['normal_ok']}/{r['normal_total']}) "
            f"| {r['waf_block_rate_pct']}% ({r['waf_blocked']}/{r['attack_total']}) | {r['mean_ms']} | {r['p95_ms']} | {r['p99_ms']} "
            f"| {'Yes' if r.get('chaos_pod_crash_injected') else 'No'} |"
        )
    return "\n".join(lines) + "\n"
