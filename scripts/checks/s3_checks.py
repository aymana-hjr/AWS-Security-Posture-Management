from config import get_client
from botocore.exceptions import ClientError


def check_public_buckets():

    s3 = get_client("s3")

    results = []

    buckets = s3.list_buckets()["Buckets"]

    for bucket in buckets:

        bucket_name = bucket["Name"]

        try:
            response = s3.get_bucket_policy_status(
                Bucket=bucket_name
            )

            is_public = response["PolicyStatus"]["IsPublic"]

            status = "FAIL" if is_public else "PASS"

        except ClientError as error:

            if error.response["Error"]["Code"] == "NoSuchBucketPolicy":
                status = "PASS"
            else:
                status = "ERROR"

        result = {
            "check_id": "C01",
            "service": "S3",
            "resource": bucket_name,
            "title": "Public S3 Bucket Policy",
            "severity": "CRITICAL",
            "status": status
        }

        results.append(result)

    return results

def check_public_access_block():

    s3 = get_client("s3")
    results = []

    buckets = s3.list_buckets()["Buckets"]

    for bucket in buckets:

        bucket_name = bucket["Name"]

        try:
            response = s3.get_public_access_block(
                Bucket=bucket_name
            )

            config = response["PublicAccessBlockConfiguration"]

            is_secure = all([
                config.get("BlockPublicAcls", False),
                config.get("IgnorePublicAcls", False),
                config.get("BlockPublicPolicy", False),
                config.get("RestrictPublicBuckets", False)
            ])

            status = "PASS" if is_secure else "FAIL"

        except ClientError as error:

            if error.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                status = "FAIL"
            else:
                status = "ERROR"

        result = {
            "check_id": "C02",
            "service": "S3",
            "resource": bucket_name,
            "title": "S3 Block Public Access",
            "severity": "HIGH",
            "status": status
        }

        results.append(result)

    return results    