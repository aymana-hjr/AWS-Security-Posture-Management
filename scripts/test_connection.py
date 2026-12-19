import boto3

# Configuration de LocalStack
config = {
    "endpoint_url": "http://127.0.0.1:4566",
    "aws_access_key_id": "test",
    "aws_secret_access_key": "test",
    "region_name": "us-east-1"
}

# Création des clients AWS
s3 = boto3.client("s3", **config)
iam = boto3.client("iam", **config)
ec2 = boto3.client("ec2", **config)

# Test S3
print("\n=== S3 Buckets ===")
for bucket in s3.list_buckets()["Buckets"]:
    print(bucket["Name"])

# Test IAM
print("\n=== IAM Users ===")
for user in iam.list_users()["Users"]:
    print(user["UserName"])

# Test EC2
print("\n=== EC2 Security Groups ===")
for group in ec2.describe_security_groups()["SecurityGroups"]:
    print(group["GroupName"])

print("\nConnexion LocalStack réussie !")