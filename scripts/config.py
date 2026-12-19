import boto3

AWS_CONFIG = {
    "endpoint_url": "http://127.0.0.1:4566",
    "aws_access_key_id": "test",
    "aws_secret_access_key": "test",
    "region_name": "us-east-1"
}


def get_client(service):
    return boto3.client(service, **AWS_CONFIG)