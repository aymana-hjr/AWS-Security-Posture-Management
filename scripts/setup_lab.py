"""
AWS Security Lab - Resource Initialization

Creates the resources required by the CSPM laboratory.

Target: LocalStack only.
Behavior: Idempotent resource creation.
"""

import os
import sys
import time

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError


ENDPOINT_URL = "http://localhost:4566"
REGION = "us-east-1"

BUCKET_NAME = "lab-sensitive-data"
IAM_USER = "lab-developer"

SECURITY_GROUPS = {
    "lab-web-sg": "Security group for CSPM SSH tests",
    "lab-admin-sg": "Security group for CSPM RDP tests",
}


def aws_client(service):
    return boto3.client(
        service,
        endpoint_url=ENDPOINT_URL,
        region_name=REGION,
        aws_access_key_id="test",
        aws_secret_access_key="test",
    )


def wait_for_localstack():
    print("[INFO] Waiting for LocalStack...")

    client = aws_client("sts")

    for attempt in range(30):
        try:
            client.get_caller_identity()
            print("[OK] LocalStack is ready.")
            return

        except (EndpointConnectionError, ClientError):
            time.sleep(2)

    raise RuntimeError("LocalStack is not available.")


def create_s3_bucket():
    print("\n[S3] Checking bucket...")

    s3 = aws_client("s3")

    try:
        s3.head_bucket(Bucket=BUCKET_NAME)
        print(f"[SKIP] Bucket already exists: {BUCKET_NAME}")

    except ClientError as error:
        code = error.response["Error"]["Code"]

        if code not in ("404", "NoSuchBucket", "NotFound"):
            raise

        s3.create_bucket(Bucket=BUCKET_NAME)
        print(f"[CREATED] Bucket: {BUCKET_NAME}")


def create_iam_user():
    print("\n[IAM] Checking user...")

    iam = aws_client("iam")

    try:
        iam.get_user(UserName=IAM_USER)
        print(f"[SKIP] IAM user already exists: {IAM_USER}")

    except ClientError as error:
        code = error.response["Error"]["Code"]

        if code not in ("NoSuchEntity", "NoSuchEntityException"):
            raise

        iam.create_user(UserName=IAM_USER)
        print(f"[CREATED] IAM user: {IAM_USER}")


def get_default_vpc(ec2):
    response = ec2.describe_vpcs(
        Filters=[
            {"Name": "is-default", "Values": ["true"]}
        ]
    )

    vpcs = response.get("Vpcs", [])

    if not vpcs:
        raise RuntimeError(
            "No default VPC found in LocalStack."
        )

    return vpcs[0]["VpcId"]


def create_security_groups():
    print("\n[EC2] Checking security groups...")

    ec2 = aws_client("ec2")
    vpc_id = get_default_vpc(ec2)

    print(f"[INFO] Default VPC: {vpc_id}")

    existing_groups = ec2.describe_security_groups(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]}
        ]
    ).get("SecurityGroups", [])

    existing_names = {
        group["GroupName"]
        for group in existing_groups
    }

    for group_name, description in SECURITY_GROUPS.items():

        if group_name in existing_names:
            print(f"[SKIP] Security Group: {group_name}")
            continue

        response = ec2.create_security_group(
            GroupName=group_name,
            Description=description,
            VpcId=vpc_id,
        )

        print(
            f"[CREATED] Security Group: {group_name} "
            f"({response['GroupId']})"
        )


def main():
    print("=" * 60)
    print("AWS SECURITY LAB - INITIALIZATION")
    print("=" * 60)

    try:
        wait_for_localstack()

        create_s3_bucket()
        create_iam_user()
        create_security_groups()

        print("\n" + "=" * 60)
        print("[SUCCESS] Laboratory resources initialized.")
        print("=" * 60)

        print("\nNext steps:")
        print("  python scripts/scanner.py --output scan_latest")

    except Exception as error:
        print(f"\n[ERROR] Initialization failed: {error}")
        sys.exit(1)


if __name__ == "__main__":
    main()