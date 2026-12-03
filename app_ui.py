"""
Security & Chaos Validation Command Center (Chrome Web UI)
Replaces raw terminal attack scripts with a live browser interface for Phase 4, 7 & 8 demos.
Run: ./.venv/bin/python app_ui.py  -> Open http://localhost:5050 in Chrome
"""

import os
from flask import Flask, Response, jsonify, render_template, request

from bas_engine import (
    clear_benchmark_history,
    export_history_csv,
    export_history_markdown,
    inspect_waf_posture,
    load_benchmark_history,
    probe_http,
    run_bas_vectors,
    run_phase8_benchmark,
    simulate_waf_drift,
    summarize_history,
)
from config import COURSE_CODE, PROJECT_NAME, STUDENT_ID, STUDENT_NAME, discover_targets

app = Flask(__name__)
ACTIVE_TARGETS = discover_targets()


@app.route("/")
def index():
    history = load_benchmark_history()
    return render_template(
        "dashboard.html",
        targets=ACTIVE_TARGETS,
        history=history,
        summary=summarize_history(history),
        student_name=STUDENT_NAME,
        student_id=STUDENT_ID,
        course_code=COURSE_CODE,
        project_name=PROJECT_NAME,
    )


@app.route("/api/targets/refresh", methods=["POST"])
def api_refresh_targets():
    global ACTIVE_TARGETS
    payload = request.get_json(silent=True) or {}
    discovered = discover_targets()
    for key in ("alb_dns_name", "application_url", "db_endpoint", "rds_kms_key_arn", "web_acl_name", "eks_cluster_name"):
        val = (payload.get(key) or "").strip() if isinstance(payload.get(key), str) else None
        if val:
            discovered[key] = val
    if discovered.get("alb_dns_name") and not payload.get("application_url"):
        discovered["application_url"] = f"http://{discovered['alb_dns_name']}"
    ACTIVE_TARGETS = discovered
    return jsonify({"ok": True, "targets": ACTIVE_TARGETS})


@app.route("/api/bas/run", methods=["POST"])
def api_run_bas():
    report = run_bas_vectors(ACTIVE_TARGETS)
    return jsonify({"ok": True, "report": report})


@app.route("/api/bas/probe", methods=["POST"])
def api_probe_single():
    payload = request.get_json(silent=True) or {}
    probe_type = payload.get("type", "sqli")
    app_url = (payload.get("app_url") or ACTIVE_TARGETS.get("application_url") or "").rstrip("/")
    if not app_url:
        return jsonify({"ok": False, "error": "ALB / Application URL is not discovered yet. Deploy AWS or enter URL above."}), 400

    probe_map = {
        "normal": (f"{app_url}/", False, "Legitimate Baseline Traffic (GET /)"),
        "sqli": (f"{app_url}/?id=1'%20OR%20'1'='1", True, "OWASP A03 SQL Injection Probe"),
        "xss": (f"{app_url}/?q=%3Cscript%3Ealert(1)%3C/script%3E", True, "OWASP A03 Reflected XSS Probe"),
    }
    if probe_type not in probe_map:
        return jsonify({"ok": False, "error": f"Unsupported probe type: {probe_type}"}), 400

    url, expect_block, label = probe_map[probe_type]
    res = probe_http(url, expect_block=expect_block, timeout=5.0)
    res["label"] = label
    res["url"] = url
    return jsonify({"ok": True, "probe": res})


@app.route("/api/waf/posture", methods=["GET"])
def api_waf_posture():
    data = inspect_waf_posture(
        web_acl_name=ACTIVE_TARGETS.get("web_acl_name") or "de-project-web-acl",
        region=ACTIVE_TARGETS.get("aws_region") or "us-east-1",
        log_group=ACTIVE_TARGETS.get("remediation_log_group") or "/aws/lambda/de-project-waf-remediate",
    )
    return jsonify(data)


@app.route("/api/waf/drift", methods=["POST"])
def api_waf_drift():
    payload = request.get_json(silent=True) or {}
    rule_name = payload.get("rule_name", "AWSManagedRulesSQLiRuleSet")
    res = simulate_waf_drift(
        web_acl_name=ACTIVE_TARGETS.get("web_acl_name") or "de-project-web-acl",
        rule_to_remove=rule_name,
        region=ACTIVE_TARGETS.get("aws_region") or "us-east-1",
    )
    status = 200 if res.get("ok") else 400
    return jsonify(res), status


@app.route("/api/chaos/benchmark", methods=["POST"])
def api_chaos_benchmark():
    payload = request.get_json(silent=True) or {}
    app_url = (payload.get("app_url") or ACTIVE_TARGETS.get("application_url") or "").strip()
    if not app_url:
        return jsonify({"ok": False, "error": "Application URL is missing. Run terraform apply or enter ALB URL first."}), 400

    rounds = max(1, min(int(payload.get("rounds", 3)), 15))
    normal_requests = max(2, min(int(payload.get("normal_requests", 10)), 50))
    attack_requests = max(2, min(int(payload.get("attack_requests", 6)), 40))
    concurrency = max(1, min(int(payload.get("concurrency", 4)), 12))
    include_pod_crash = bool(payload.get("include_pod_crash", False))

    res = run_phase8_benchmark(
        app_url=app_url,
        rounds=rounds,
        normal_requests=normal_requests,
        attack_requests=attack_requests,
        include_pod_crash=include_pod_crash,
        concurrency=concurrency,
    )
    return jsonify({"ok": True, **res})


@app.route("/api/chaos/clear", methods=["POST"])
def api_chaos_clear():
    clear_benchmark_history()
    return jsonify({"ok": True, "history": [], "summary": summarize_history([])})


@app.route("/api/chaos/export/csv", methods=["GET"])
def api_export_csv():
    content = export_history_csv(load_benchmark_history())
    return Response(
        content,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=phase8_benchmark_history.csv"},
    )


@app.route("/api/chaos/export/md", methods=["GET"])
def api_export_md():
    content = export_history_markdown(load_benchmark_history())
    return Response(
        content,
        mimetype="text/markdown",
        headers={"Content-Disposition": "attachment; filename=phase8_benchmark_summary.md"},
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5050"))
    print(f"Security & Chaos Command Center running on http://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=False)
