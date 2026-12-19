import boto3
import argparse
import logging
from botocore.exceptions import ClientError
import json


# Configuration LocalStack
ENDPOINT_URL = "http://127.0.0.1:4566"
REGION = "us-east-1"

session = boto3.Session(
    aws_access_key_id="test",
    aws_secret_access_key="test",
    region_name=REGION
)

s3 = session.client("s3", endpoint_url=ENDPOINT_URL)
iam = session.client("iam", endpoint_url=ENDPOINT_URL)
ec2 = session.client("ec2", endpoint_url=ENDPOINT_URL)

# Configuration des logs
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

logger = logging.getLogger("remediation")

def remediate_c01(bucket, apply=False):

    logger.info(f"[C01] Checking bucket: {bucket}")

    try:
        response = s3.get_bucket_policy_status(
            Bucket=bucket
        )

        is_public = response["PolicyStatus"]["IsPublic"]

        if not is_public:
            logger.info("[C01] SKIP - Bucket policy is not public")
            return

        logger.warning("[C01] Public bucket policy detected")

        if not apply:
            logger.info(
                "[C01] DRY RUN - Would delete public bucket policy"
            )
            return

        s3.delete_bucket_policy(Bucket=bucket)

        logger.info("[C01] SUCCESS - Public bucket policy removed")

    except ClientError as e:

        error_code = e.response["Error"]["Code"]

        if error_code == "NoSuchBucketPolicy":
            logger.info("[C01] SKIP - No bucket policy found")
        else:
            logger.error(f"[C01] ERROR - {e}")
            raise


def remediate_c02(bucket, apply=False):

    logger.info(f"[C02] Checking bucket: {bucket}")

    desired_config = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True
    }

    try:
        response = s3.get_public_access_block(
            Bucket=bucket
        )

        current_config = response[
            "PublicAccessBlockConfiguration"
        ]

    except ClientError as e:

        error_code = e.response["Error"]["Code"]

        if error_code == "NoSuchPublicAccessBlockConfiguration":
            current_config = {}
        else:
            logger.error(f"[C02] ERROR - {e}")
            raise

    if all(
        current_config.get(key) is True
        for key in desired_config
    ):
        logger.info(
            "[C02] SKIP - Block Public Access already enabled"
        )
        return

    logger.warning(
        "[C02] Incomplete Block Public Access configuration"
    )

    if not apply:
        logger.info(
            "[C02] DRY RUN - Would enable all public access protections"
        )
        return

    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration=desired_config
    )

    verified_config = s3.get_public_access_block(
        Bucket=bucket
    )["PublicAccessBlockConfiguration"]

    if all(
        verified_config.get(key) is True
        for key in desired_config
    ):
        logger.info(
            "[C02] SUCCESS - Block Public Access enabled and verified"
        )
    else:
        raise RuntimeError(
            "[C02] Verification failed"
        )

def remediate_c03(iam, apply=False):
    username = "lab-developer"
    admin_arn = "arn:aws:iam::aws:policy/AdministratorAccess"

    logging.info("[C03] Checking IAM user: %s", username)

    policies = [
        policy
        for page in iam.get_paginator(
            "list_attached_user_policies"
        ).paginate(UserName=username)
        for policy in page["AttachedPolicies"]
    ]

    has_admin = any(
        policy["PolicyArn"] == admin_arn
        for policy in policies
    )

    if not has_admin:
        logging.info(
            "[C03] SKIP - AdministratorAccess not attached"
        )
        return

    logging.warning(
        "[C03] Excessive IAM permissions detected"
    )

    if not apply:
        logging.info(
            "[C03] DRY RUN - Would replace AdministratorAccess "
            "with least privilege policy"
        )
        return

    least_privilege_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowEC2ReadOnly",
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeInstances",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeVpcs"
                ],
                "Resource": "*"
            }
        ]
    }

    iam.put_user_policy(
        UserName=username,
        PolicyName="LabDeveloperLeastPrivilege",
        PolicyDocument=json.dumps(least_privilege_policy)
    )

    iam.detach_user_policy(
        UserName=username,
        PolicyArn=admin_arn
    )

    remaining = [
        policy
        for page in iam.get_paginator(
            "list_attached_user_policies"
        ).paginate(UserName=username)
        for policy in page["AttachedPolicies"]
    ]

    if any(p["PolicyArn"] == admin_arn for p in remaining):
        raise RuntimeError("[C03] AdministratorAccess still attached")

    logging.info(
        "[C03] SUCCESS - AdministratorAccess removed"
    )

    logging.info(
        "[C03] SUCCESS - Least privilege policy installed"
    )  


def remediate_c04(ec2, apply=False):
    trusted_cidr = "192.168.1.0/24"

    groups = ec2.describe_security_groups(
        Filters=[
            {
                "Name": "group-name",
                "Values": ["lab-web-sg"]
            }
        ]
    )["SecurityGroups"]

    for group in groups:
        group_id = group["GroupId"]
        group_name = group["GroupName"]

        logging.info(
            "[C04] Checking security group: %s",
            group_name
        )

        vulnerable = any(
            rule.get("IpProtocol") == "tcp"
            and rule.get("FromPort") == 22
            and rule.get("ToPort") == 22
            and any(
                ip.get("CidrIp") == "0.0.0.0/0"
                for ip in rule.get("IpRanges", [])
            )
            for rule in group["IpPermissions"]
        )

        if not vulnerable:
            logging.info(
                "[C04] SKIP - No unrestricted SSH rule found"
            )
            continue

        logging.warning(
            "[C04] Unrestricted SSH access detected"
        )

        if not apply:
            logging.info(
                "[C04] DRY RUN - Would restrict SSH to %s",
                trusted_cidr
            )
            continue

        # Ajouter la règle sécurisée si nécessaire
        trusted_exists = any(
            rule.get("IpProtocol") == "tcp"
            and rule.get("FromPort") == 22
            and rule.get("ToPort") == 22
            and any(
                ip.get("CidrIp") == trusted_cidr
                for ip in rule.get("IpRanges", [])
            )
            for rule in group["IpPermissions"]
        )

        if not trusted_exists:
            ec2.authorize_security_group_ingress(
                GroupId=group_id,
                IpProtocol="tcp",
                FromPort=22,
                ToPort=22,
                CidrIp=trusted_cidr
            )

        # Supprimer la règle dangereuse
        ec2.revoke_security_group_ingress(
            GroupId=group_id,
            IpProtocol="tcp",
            FromPort=22,
            ToPort=22,
            CidrIp="0.0.0.0/0"
        )

        logging.info(
            "[C04] SUCCESS - Unrestricted SSH rule removed"
        )

        logging.info(
            "[C04] SUCCESS - SSH restricted to %s",
            trusted_cidr
        )  

def remediate_c05(ec2, apply=False):
    trusted_cidr = "192.168.1.0/24"

    groups = ec2.describe_security_groups(
        Filters=[
            {
                "Name": "group-name",
                "Values": ["lab-admin-sg"]
            }
        ]
    )["SecurityGroups"]

    for group in groups:
        group_id = group["GroupId"]
        group_name = group["GroupName"]

        logging.info(
            "[C05] Checking security group: %s",
            group_name
        )

        vulnerable = any(
            rule.get("IpProtocol") == "tcp"
            and rule.get("FromPort") == 3389
            and rule.get("ToPort") == 3389
            and any(
                ip.get("CidrIp") == "0.0.0.0/0"
                for ip in rule.get("IpRanges", [])
            )
            for rule in group["IpPermissions"]
        )

        if not vulnerable:
            logging.info(
                "[C05] SKIP - No unrestricted RDP rule found"
            )
            continue

        logging.warning(
            "[C05] Unrestricted RDP access detected"
        )

        if not apply:
            logging.info(
                "[C05] DRY RUN - Would restrict RDP to %s",
                trusted_cidr
            )
            continue

        trusted_exists = any(
            rule.get("IpProtocol") == "tcp"
            and rule.get("FromPort") == 3389
            and rule.get("ToPort") == 3389
            and any(
                ip.get("CidrIp") == trusted_cidr
                for ip in rule.get("IpRanges", [])
            )
            for rule in group["IpPermissions"]
        )

        if not trusted_exists:
            ec2.authorize_security_group_ingress(
                GroupId=group_id,
                IpProtocol="tcp",
                FromPort=3389,
                ToPort=3389,
                CidrIp=trusted_cidr
            )

        ec2.revoke_security_group_ingress(
            GroupId=group_id,
            IpProtocol="tcp",
            FromPort=3389,
            ToPort=3389,
            CidrIp="0.0.0.0/0"
        )

        logging.info(
            "[C05] SUCCESS - Unrestricted RDP rule removed"
        )

        logging.info(
            "[C05] SUCCESS - RDP restricted to %s",
            trusted_cidr
        )    


def main():
    parser = argparse.ArgumentParser(
        description="AWS Security Remediation Engine"
    )

    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply security remediations"
    )

    args = parser.parse_args()

    print("=" * 60)
    print("       AWS SECURITY REMEDIATION ENGINE")
    print("=" * 60)

    if args.apply:
        logger.info("Mode: APPLY")
    else:
        logger.info("Mode: DRY RUN")

    logger.info("Remediation engine initialized")

    remediate_c01(
      bucket="lab-sensitive-data",
      apply=args.apply
    )

    remediate_c02(
      bucket="lab-sensitive-data",
      apply=args.apply
    )

    iam = boto3.client(
      "iam",
      endpoint_url="http://127.0.0.1:4566",
      region_name="us-east-1",
      aws_access_key_id="test",
      aws_secret_access_key="test"
    )
    remediate_c03(iam, apply=args.apply)

    ec2 = boto3.client(
      "ec2",
      endpoint_url="http://127.0.0.1:4566",
      region_name="us-east-1",
      aws_access_key_id="test",
      aws_secret_access_key="test"
    )
    remediate_c04(ec2, apply=args.apply)

    remediate_c05(ec2, apply=args.apply)


if __name__ == "__main__":
    main()