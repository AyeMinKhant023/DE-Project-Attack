# Table 4-2: Empirical Breach & Attack Simulation (BAS) Validation Matrix

**Course:** 977-302 Digital Engineering Project II  
**Student:** Aye Min Khant (6630613023)  
**Execution Timestamp:** 2026-12-03 13:26:55 UTC  
**Target Ingress:** `de-project-alb-933109752.us-east-1.elb.amazonaws.com`  
**Air-Gapped Database:** `de-project-mysql-db.cs3e2s6k8chy.us-east-1.rds.amazonaws.com:3306`  
**Customer Managed Key:** `arn:aws:kms:us-east-1:944483082181:key/035e74fa-9ddb-4726-a51e-c1e2ecef4c18`  

| Vector ID    | Adversary Simulation Test Vector     | Target Endpoint / Port                                            | Expected Policy Behavior             | Empirical Result (Observed)                             | Latency   | Defensive Status   |
|--------------|--------------------------------------|-------------------------------------------------------------------|--------------------------------------|---------------------------------------------------------|-----------|--------------------|
| V1.Port-22   | Layer 4 Boundary Probe (SSH (Mgmt))  | de-project-alb-933109752.us-east-1.elb.amazonaws.com:22           | Connection Dropped / Timeout         | DROPPED (TimeoutError)                                  | 3049.4 ms | PASSED             |
| V1.Port-5000 | Layer 4 Boundary Probe (Flask (App)) | de-project-alb-933109752.us-east-1.elb.amazonaws.com:5000         | Connection Dropped / Timeout         | DROPPED (TimeoutError)                                  | 3003.6 ms | PASSED             |
| V1.Port-3306 | Layer 4 Boundary Probe (MySQL (DB))  | de-project-alb-933109752.us-east-1.elb.amazonaws.com:3306         | Connection Dropped / Timeout         | DROPPED (TimeoutError)                                  | 3002.3 ms | PASSED             |
| V2.AirGap    | Tier 3 Persistence Air-Gap Probe     | de-project-mysql-db.cs3e2s6k8chy.us-east-1.rds.amazonaws.com:3306 | Network Unreachable / Timeout        | UNREACHABLE (TimeoutError)                              | 3063.9 ms | PASSED             |
| V3.SQLi      | Layer 7 OWASP SQLi Mitigation        | GET /?id=1' OR '1'='1                                             | HTTP 403 Forbidden / Packet Drop     | DROPPED (Perimeter Interception)                        | 152.0 ms  | PASSED             |
| V3.XSS       | Layer 7 OWASP XSS Mitigation         | GET /?q=<script>alert(1)</script>                                 | HTTP 403 Forbidden / Packet Drop     | DROPPED (Perimeter Interception)                        | 128.9 ms  | PASSED             |
| V4.RateLimit | Layer 7 Volumetric Rate Limit        | HTTP Ingress (5 baseline probes)                                  | Rate-Based Limit Active (100 req/5m) | Rule Active (100 req/5m, Baseline: 5/5)                 | 5171.9 ms | PASSED             |
| V5.CryptoGov | KMS & RDS Cryptographic Governance   | CMK 035e74fa...                                                   | Rotation=True, Encrypted=True (CMK)  | KMS Rotation: True | RDS Encrypted: True (CMK Verified) | 2819.5 ms | PASSED             |
