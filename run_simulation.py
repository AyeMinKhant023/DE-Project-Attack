"""
Breach & Attack Simulation (BAS) Empirical Execution Engine (CLI)
Course: 977-302 Digital Engineering Project II
Author: Aye Min Khant (6630613023)
Phase 4: Automated Breach & Attack Simulation & Table 4-2 Generator
"""

from datetime import datetime, timezone
import os
from tabulate import tabulate

from bas_engine import run_bas_vectors
from config import COURSE_CODE, STUDENT_ID, STUDENT_NAME, TARGETS


def run_full_simulation():
    print("=" * 85)
    print("  BREACH & ATTACK SIMULATION (BAS) TEST HARNESS — PHASE 4")
    print(f"  {COURSE_CODE}")
    print(f"  Investigator: {STUDENT_NAME} ({STUDENT_ID})")
    print(f"  Execution Timestamp: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print("=" * 85)
    print(f"  [+] Target Ingress ALB:  {TARGETS['alb_dns_name']}")
    print(f"  [+] Target RDS Endpoint: {TARGETS['db_endpoint']}")
    print(f"  [+] Target KMS CMK ARN:  {TARGETS['rds_kms_key_arn']}")
    print("=" * 85)
    print("\n[*] Initiating Adversary Emulation Vectors...\n")

    report = run_bas_vectors(TARGETS, log_fn=print)
    rows = [
        [
            v["vector_id"],
            v["name"],
            v["target"],
            v["expected"],
            v["observed"],
            f"{v['latency_ms']:.1f} ms",
            v["status"],
        ]
        for v in report["vectors"]
    ]

    headers = [
        "Vector ID",
        "Adversary Simulation Test Vector",
        "Target Endpoint / Port",
        "Expected Policy Behavior",
        "Empirical Result (Observed)",
        "Latency",
        "Defensive Status",
    ]

    print("\n" + "=" * 115)
    print("  TABLE 4-2: EMPIRICAL BREACH & ATTACK SIMULATION (BAS) VALIDATION MATRIX")
    print(f"  {COURSE_CODE} | {STUDENT_NAME} ({STUDENT_ID})")
    print("=" * 115)
    print(tabulate(rows, headers=headers, tablefmt="fancy_grid"))

    md_table = tabulate(rows, headers=headers, tablefmt="github")
    md_content = f"""# Table 4-2: Empirical Breach & Attack Simulation (BAS) Validation Matrix

**Course:** {COURSE_CODE}  
**Student:** {STUDENT_NAME} ({STUDENT_ID})  
**Execution Timestamp:** {report['timestamp_utc']}  
**Target Ingress:** `{TARGETS['alb_dns_name']}`  
**Air-Gapped Database:** `{TARGETS['db_endpoint']}`  
**Customer Managed Key:** `{TARGETS['rds_kms_key_arn']}`  

{md_table}
"""
    out_file = os.path.join(os.path.dirname(__file__), "table_4_2_results.md")
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(md_content)
    print(f"\n[+] Report table saved successfully to: {out_file}")


if __name__ == "__main__":
    run_full_simulation()
