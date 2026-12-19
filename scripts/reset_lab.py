import json
from config import get_client
from botocore.exceptions import ClientError

s3 = get_client("s3")
iam = get_client("iam")
ec2 = get_client("ec2")


def reset_s3():
    bucket = "lab-sensitive-data"

    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False
        }
    )

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/*"
            }
        ]
    }

    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps(policy)
    )

    print("[OK] C01 and C02 test configurations restored")


def reset_iam():
    iam.attach_user_policy(
        UserName="lab-developer",
        PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess"
    )

    print("[OK] C03 test configuration restored")


def reset_network(group_id, port):

    try:
        ec2.authorize_security_group_ingress(
            GroupId=group_id,
            IpProtocol="tcp",
            FromPort=port,
            ToPort=port,
            CidrIp="0.0.0.0/0"
        )

        print(f"[OK] Test rule restored for port {port}")

    except ClientError as error:

        if error.response["Error"]["Code"] == "InvalidPermission.Duplicate":
            print(f"[SKIP] Rule already exists for port {port}")
        else:
            raise


def main():

    clients = [s3, iam, ec2]

    if any(
        client.meta.endpoint_url.rstrip("/")
        != "http://127.0.0.1:4566"
        for client in clients
    ):
        raise RuntimeError("Only LocalStack is allowed")

    print("=" * 60)
    print("       LOCALSTACK LAB RESET")
    print("=" * 60)

    confirmation = input(
        "Restore insecure test configurations? (yes/no): "
    )

    if confirmation.lower() != "yes":
        print("Operation cancelled")
        return

    reset_s3()
    reset_iam()

    reset_network("sg-d37435ba1c2538988", 22)
    reset_network("sg-e3b3eb5a3171ceac9", 3389)

    print("=" * 60)
    print("Test configurations restored")
    print("=" * 60)


if __name__ == "__main__":
    main()