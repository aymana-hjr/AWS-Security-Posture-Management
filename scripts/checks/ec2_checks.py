from config import get_client
from botocore.exceptions import ClientError


def check_open_port(port, check_id, title):

    ec2 = get_client("ec2")
    results = []

    try:
        paginator = ec2.get_paginator("describe_security_groups")

        for page in paginator.paginate():

            for group in page["SecurityGroups"]:

                group_name = group["GroupName"]
                group_id = group["GroupId"]

                status = "PASS"
                details = []

                # Analyser les règles entrantes
                for rule in group.get("IpPermissions", []):

                    protocol = rule.get("IpProtocol")

                    # Vérifier si le port est autorisé
                    if protocol == "-1":
                        port_allowed = True

                    elif protocol in ("tcp", "6"):
                        port_allowed = (
                            rule.get("FromPort", 0)
                            <= port
                            <= rule.get("ToPort", 0)
                        )

                    else:
                        port_allowed = False

                    if not port_allowed:
                        continue

                    # Vérifier les adresses IPv4
                    for ip_range in rule.get("IpRanges", []):

                        if ip_range.get("CidrIp") == "0.0.0.0/0":

                            status = "FAIL"
                            details.append(
                                f"Port {port} open to 0.0.0.0/0"
                            )

                    # Vérifier les adresses IPv6
                    for ip_range in rule.get("Ipv6Ranges", []):

                        if ip_range.get("CidrIpv6") == "::/0":

                            status = "FAIL"
                            details.append(
                                f"Port {port} open to ::/0"
                            )

                results.append({
                    "check_id": check_id,
                    "service": "EC2",
                    "resource": group_name,
                    "resource_id": group_id,
                    "title": title,
                    "severity": "HIGH",
                    "status": status,
                    "details": details
                })

    except ClientError as error:

        results.append({
            "check_id": check_id,
            "service": "EC2",
            "resource": "Security Groups",
            "title": title,
            "severity": "HIGH",
            "status": "ERROR",
            "details": [str(error)]
        })

    return results


# C04 : SSH ouvert à tous
def check_open_ssh():

    return check_open_port(
        22,
        "C04",
        "Unrestricted SSH Access"
    )


# C05 : RDP ouvert à tous
def check_open_rdp():

    return check_open_port(
        3389,
        "C05",
        "Unrestricted RDP Access"
    )