from config import get_client
from botocore.exceptions import ClientError


def check_excessive_permissions():

    iam = get_client("iam")
    results = []

    users = iam.list_users()["Users"]

    for user in users:

        username = user["UserName"]
        status = "PASS"
        excessive_policies = []

        try:
            policies = iam.list_attached_user_policies(
                UserName=username
            )["AttachedPolicies"]

            for policy in policies:

                policy_arn = policy["PolicyArn"]

                # Recuperer la version active
                policy_info = iam.get_policy(
                    PolicyArn=policy_arn
                )

                version_id = policy_info["Policy"]["DefaultVersionId"]

                # Recuperer le document JSON
                policy_version = iam.get_policy_version(
                    PolicyArn=policy_arn,
                    VersionId=version_id
                )

                document = policy_version["PolicyVersion"]["Document"]

                statements = document["Statement"]

                if isinstance(statements, dict):
                    statements = [statements]

                # Analyser les permissions
                for statement in statements:

                    actions = statement.get("Action", [])
                    resources = statement.get("Resource", [])

                    if (
                        statement.get("Effect") == "Allow"
                        and "*" in (
                            [actions] if isinstance(actions, str)
                            else actions
                        )
                        and "*" in (
                            [resources] if isinstance(resources, str)
                            else resources
                        )
                    ):
                        status = "FAIL"
                        excessive_policies.append(
                            policy["PolicyName"]
                        )
                        break

        except ClientError:
            if status != "FAIL":
                status = "ERROR"

        results.append({
            "check_id": "C03",
            "service": "IAM",
            "resource": username,
            "title": "Excessive IAM Permissions",
            "severity": "CRITICAL",
            "status": status,
            "details": excessive_policies
        })

    return results