from checks.s3_checks import (
    check_public_buckets,
    check_public_access_block
)

from checks.iam_checks import (
    check_excessive_permissions
)

from checks.ec2_checks import (
    check_open_ssh,
    check_open_rdp
)
from scoring import calculate_score

from reporting import export_json, export_csv

import argparse

parser = argparse.ArgumentParser(
    description="AWS Security Posture Scanner"
)

parser.add_argument(
    "--output",
    choices=["scan_before", "scan_after", "scan_latest"],
    default="scan_latest",
    help="Output report name"
)

args = parser.parse_args()

print("=" * 50)
print("       AWS SECURITY POSTURE SCANNER")
print("=" * 50)

results = []

# S3 Security Checks
results.extend(check_public_buckets())
results.extend(check_public_access_block())

# IAM Security Checks
results.extend(check_excessive_permissions())

# EC2 Security Checks
results.extend(check_open_ssh())
results.extend(check_open_rdp())

# Display results
for result in results:

    print(f"\nCheck ID  : {result['check_id']}")
    print(f"Service   : {result['service']}")
    print(f"Resource  : {result['resource']}")
    print(f"Title     : {result['title']}")
    print(f"Severity  : {result['severity']}")
    print(f"Status    : {result['status']}")

    if result.get("details"):
        print(f"Details   : {result['details']}")


summary = calculate_score(results)

print("\n" + "=" * 50)
print("          SECURITY POSTURE SUMMARY")
print("=" * 50)

print(f"Total Evaluations : {summary['total']}")
print(f"Passed            : {summary['passed']}")
print(f"Failed            : {summary['failed']}")
print(f"Errors            : {summary['errors']}")
print(f"Critical Findings : {summary['critical']}")
print(f"High Findings     : {summary['high']}")

if summary["score"] is not None:
    print(f"Security Score    : {summary['score']}%")
else:
    print("Security Score    : N/A")

if summary["errors"] > 0:
    print("Warning           : Incomplete scan")

print("=" * 50)


print("\n" + "=" * 50)
print("             REPORT GENERATION")
print("=" * 50)

export_json(results, summary, filename=f"{args.output}.json")
export_csv(results, filename=f"{args.output}.csv")
print("=" * 50)