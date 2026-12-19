# AWS Security Posture Management (CSPM)

### Automated Cloud Security Auditing & Remediation with Python, Boto3 and LocalStack

An academic Cloud Security project that demonstrates how to identify, assess, visualize and automatically remediate security misconfigurations in a simulated AWS environment.

The platform implements five security controls across Amazon S3, AWS IAM and Amazon EC2, generates JSON/CSV audit reports, and provides an interactive Streamlit dashboard to visualize security posture improvements.

> **Environment:** LocalStack — AWS services simulated locally.  
> **Project type:** Academic Cloud Security / DevSecOps project.  
> **Author:** Aymen HAJRY — ENSA Khouribga, Cloud Security & Software Engineering.

---

## 1. Project Overview

Cloud infrastructure misconfigurations can expose sensitive data, grant excessive permissions and leave administrative services accessible from untrusted networks.

This project implements a lightweight **Cloud Security Posture Management (CSPM)** solution designed to:

- Detect insecure AWS configurations.
- Evaluate cloud security posture.
- Classify findings by severity.
- Generate structured security reports.
- Automatically remediate identified misconfigurations.
- Validate remediation effectiveness.
- Visualize security improvements through an interactive dashboard.

The project uses LocalStack to simulate AWS resources without requiring a production AWS account.

## 2. Architecture

```text
                 AWS SECURITY POSTURE MANAGEMENT
                              |
                        LocalStack
                              |
                +-------------+-------------+
                |             |             |
               S3            IAM           EC2
                |             |             |
                +-------------+-------------+
                              |
                     Python / Boto3
                              |
                      Security Scanner
                              |
                   Security Score Engine
                              |
                    JSON / CSV Reports
                              |
               +--------------+--------------+
               |                             |
        Streamlit Dashboard          Remediation Engine
               |                             |
        Security Analytics             DRY RUN / APPLY
               |                             |
        Before / After                 Security Fixes
               |                             |
               +--------------+--------------+
                              |
                     Validation Scan
```

## 3. Technology Stack

| Technology | Purpose |
|---|---|
| Python | Security automation |
| Boto3 | AWS API interactions |
| LocalStack | Local AWS simulation |
| Docker | Containerized infrastructure |
| AWS CLI | AWS resource configuration and verification |
| Streamlit | Interactive security dashboard |
| Pandas | Data processing |
| Plotly | Security analytics and visualizations |
| JSON / CSV | Security audit reporting |
| Git / GitHub | Version control |

## 4. Security Controls

The scanner implements five security controls.

| ID | AWS Service | Security Check | Severity |
|---|---|---|---|
| C01 | S3 | Public S3 Bucket Policy | Critical |
| C02 | S3 | S3 Block Public Access | High |
| C03 | IAM | Excessive IAM Permissions | Critical |
| C04 | EC2 | Unrestricted SSH Access (Port 22) | High |
| C05 | EC2 | Unrestricted RDP Access (Port 3389) | High |

### C01 — Public S3 Bucket Policy

Detects public bucket policies that may expose S3 objects.

**Remediation:** Remove the public bucket policy.

### C02 — S3 Block Public Access

Checks whether the four S3 Block Public Access settings are enabled.

**Remediation:** Enable all four settings.

### C03 — Excessive IAM Permissions

Detects the directly attached `AdministratorAccess` policy on the lab IAM user.

**Remediation:** Replace administrative access with a restricted inline policy.

### C04 — Unrestricted SSH Access

Detects SSH access on TCP port 22 from `0.0.0.0/0`.

**Remediation:** Restrict access to the laboratory CIDR `192.168.1.0/24`.

### C05 — Unrestricted RDP Access

Detects RDP access on TCP port 3389 from `0.0.0.0/0`.

**Remediation:** Restrict access to the laboratory CIDR `192.168.1.0/24`.

> The remediation CIDR is a laboratory example, not a universal production recommendation.

## 5. Installation

### Prerequisites

- Python 3.11 or later
- Docker Desktop
- Docker Compose
- AWS CLI
- Git

### Clone the repository

```bash
git clone <YOUR_REPOSITORY_URL>
cd AWS-Security-Lab
```

### Create a virtual environment

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Install dependencies

```powershell
python -m pip install -r requirements.txt
```

### Start LocalStack

```powershell
docker compose up -d
```

### Verify the environment

```powershell
docker compose ps
```

The AWS API endpoint used by the laboratory is:

```text
http://127.0.0.1:4566
```

## 6. Run the Security Scanner

Run a standard scan:

```powershell
python scripts/scanner.py
```

This generates:

```text
reports/scan_latest.json
reports/scan_latest.csv
```

Generate a named report:

```powershell
python scripts/scanner.py --output scan_after
```

The scanner evaluates the configured S3, IAM and EC2 resources and calculates a security score.

## 7. Automated Remediation

The remediation engine supports two execution modes.

### DRY RUN

```powershell
python scripts/remediation.py
```

Displays proposed changes without applying them.

### APPLY

```powershell
python scripts/remediation.py --apply
```

Applies the implemented remediation actions.

**Warning:** Run remediation only against the authorized LocalStack laboratory environment.

The remediation engine is designed to avoid repeating already completed corrections.

## 8. Security Results

The laboratory was evaluated before and after remediation.

| Metric | Before | After |
|---|---:|---:|
| Security Score | 44.44% | 100% |
| Total Evaluations | 9 | 9 |
| Passed | 4 | 9 |
| Failed | 5 | 0 |
| Errors | 0 | 0 |
| Critical Findings | 2 | 0 |
| High Findings | 3 | 0 |

### Key Results

**Security Score Improvement:** +55.56 percentage points.

**Remediated Findings:** 5/5.

**Remaining Failed Evaluations:** 0.

These results apply only to the five implemented controls and nine evaluations in the LocalStack laboratory.

## 9. Streamlit Dashboard

Start the dashboard:

```powershell
python -m streamlit run dashboard/app.py
```

The dashboard includes four sections:

1. **Security Overview:** Security score, compliance metrics and risk distribution.
2. **Security Findings:** Findings with service, severity and status filters.
3. **Remediation Analysis:** Before/after comparison and remediation metrics.
4. **Reports & Exports:** Downloadable JSON and CSV reports.

### Dashboard Screenshot

![AWS CSPM Dashboard](evidence/dashboard_final.png)

## 10. Reporting

The project generates structured JSON and CSV reports.

| Report | Description |
|---|---|
| `baseline.json` | Initial security baseline |
| `scan_before.json` | Before-remediation scan |
| `scan_after.json` | After-remediation scan |
| `scan_latest.json` | Most recent standard scan |

The historical baseline is preserved to support comparisons.

## 11. Testing and Validation

The project was tested using the following workflow:

1. Restore intentionally insecure configurations in LocalStack.
2. Execute the security scanner.
3. Confirm five security findings.
4. Execute remediation in DRY RUN mode.
5. Verify that DRY RUN does not change the findings.
6. Execute remediation with `--apply`.
7. Run the scanner again.
8. Confirm that all nine evaluations pass.
9. Repeat remediation to verify idempotent behavior.

The global End-to-End test demonstrated the correction of all five identified misconfigurations within the tested environment.

## 12. Project Limitations

This project is an academic proof of concept, not a complete production CSPM platform.

Current limitations include:

- AWS services are simulated using LocalStack.
- Only S3, IAM and EC2 are evaluated.
- Only five security control types are implemented.
- The IAM check does not perform comprehensive effective-permission analysis.
- The network checks focus on specified TCP ports and IPv4 exposure.
- The dashboard is read-only and uses generated report files.
- The security score measures compliance with the implemented checks, not overall AWS security.

## 13. Future Improvements

Potential extensions include:

- AWS Security Hub integration.
- AWS Config integration.
- CIS AWS Foundations Benchmark coverage.
- Additional services such as CloudTrail, KMS and RDS.
- Scheduled security scans.
- Alerts and notifications.
- CI/CD security checks.
- Containerized deployment.
- Role-based dashboard access.
- Historical security trends.

## 14. Academic Context

**Institution:** École Nationale des Sciences Appliquées de Khouribga (ENSAK)  
**University:** Université Sultan Moulay Slimane  
**Program:** Computer Engineering  
**Specialization:** Cloud Security and Software Engineering (SCIL)  
**Academic Year:** 2026–2027

## Author

**Aymen HAJRY**

Computer Engineering Student — ENSA Khouribga

Specialization: Cloud Security & Software Engineering

**Project domains:** Cloud Security, DevSecOps, AWS Security, Python Automation.