#!/usr/bin/env python3
"""
CloudTrail to Elasticsearch - Elastic ECS-compliant mapping
Matches: https://www.elastic.co/docs/reference/integrations/aws/cloudtrail
"""

import json
import re
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional
from elasticsearch import Elasticsearch, helpers

# ============================================================================
# CONFIGURATION
# ============================================================================

ES_HOST = "http://localhost:9200"
INDEX_PREFIX = "logs-aws.cloudtrail"  # Elastic's default pattern
BATCH_SIZE = 500

# ============================================================================
# ELASTICSEARCH CLIENT
# ============================================================================

es = Elasticsearch([ES_HOST])

# ============================================================================
# INDEX TEMPLATE (matches Elastic's AWS integration)
# ============================================================================

INDEX_TEMPLATE = {
    "index_patterns": [f"{INDEX_PREFIX}-*"],
    "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 0,
        "index.mapping.total_fields.limit": 2000
    },
    "mappings": {
        "dynamic": "true",
        "properties": {
            # === ECS Base Fields ===
            "@timestamp": {"type": "date"},
            "message": {"type": "text"},
            "tags": {"type": "keyword"},
            "labels": {"type": "object", "dynamic": "true"},
            
            # === ECS Event Fields ===
            "event": {
                "properties": {
                    "action": {"type": "keyword"},
                    "category": {"type": "keyword"},
                    "created": {"type": "date"},
                    "dataset": {"type": "keyword"},
                    "id": {"type": "keyword"},
                    "ingested": {"type": "date"},
                    "kind": {"type": "keyword"},
                    "module": {"type": "keyword"},
                    "original": {"type": "keyword", "index": False, "doc_values": False},
                    "outcome": {"type": "keyword"},
                    "provider": {"type": "keyword"},
                    "type": {"type": "keyword"}
                }
            },
            
            # === ECS Cloud Fields ===
            "cloud": {
                "properties": {
                    "account": {
                        "properties": {
                            "id": {"type": "keyword"},
                            "name": {"type": "keyword"}
                        }
                    },
                    "availability_zone": {"type": "keyword"},
                    "instance": {
                        "properties": {
                            "id": {"type": "keyword"},
                            "name": {"type": "keyword"}
                        }
                    },
                    "machine": {
                        "properties": {
                            "type": {"type": "keyword"}
                        }
                    },
                    "project": {
                        "properties": {
                            "id": {"type": "keyword"}
                        }
                    },
                    "provider": {"type": "keyword"},
                    "region": {"type": "keyword"},
                    "service": {
                        "properties": {
                            "name": {"type": "keyword"}
                        }
                    }
                }
            },
            
            # === ECS Source Fields ===
            "source": {
                "properties": {
                    "address": {"type": "keyword"},
                    "as": {
                        "properties": {
                            "number": {"type": "long"},
                            "organization": {
                                "properties": {
                                    "name": {"type": "keyword"}
                                }
                            }
                        }
                    },
                    "geo": {
                        "properties": {
                            "city_name": {"type": "keyword"},
                            "continent_name": {"type": "keyword"},
                            "country_iso_code": {"type": "keyword"},
                            "country_name": {"type": "keyword"},
                            "location": {"type": "geo_point"},
                            "region_iso_code": {"type": "keyword"},
                            "region_name": {"type": "keyword"}
                        }
                    },
                    "ip": {"type": "ip"}
                }
            },
            
            # === ECS User Fields ===
            "user": {
                "properties": {
                    "id": {"type": "keyword"},
                    "name": {"type": "keyword"},
                    "target": {
                        "properties": {
                            "id": {"type": "keyword"},
                            "name": {"type": "keyword"},
                            "group": {
                                "properties": {
                                    "id": {"type": "keyword"},
                                    "name": {"type": "keyword"}
                                }
                            }
                        }
                    }
                }
            },
            
            # === ECS User Agent Fields ===
            "user_agent": {
                "properties": {
                    "device": {
                        "properties": {
                            "name": {"type": "keyword"}
                        }
                    },
                    "name": {"type": "keyword"},
                    "original": {"type": "keyword"},
                    "version": {"type": "keyword"}
                }
            },
            
            # === ECS Related Fields (for correlation) ===
            "related": {
                "properties": {
                    "user": {"type": "keyword"},
                    "ip": {"type": "ip"},
                    "hash": {"type": "keyword"}
                }
            },
            
            # === ECS Threat Fields ===
            "threat": {
                "properties": {
                    "framework": {"type": "keyword"},
                    "tactic": {
                        "properties": {
                            "id": {"type": "keyword"},
                            "name": {"type": "keyword"},
                            "reference": {"type": "keyword"}
                        }
                    },
                    "technique": {
                        "properties": {
                            "id": {"type": "keyword"},
                            "name": {"type": "keyword"},
                            "reference": {"type": "keyword"},
                            "subtechnique": {
                                "properties": {
                                    "id": {"type": "keyword"},
                                    "name": {"type": "keyword"},
                                    "reference": {"type": "keyword"}
                                }
                            }
                        }
                    }
                }
            },
            
            # === ECS Error Fields ===
            "error": {
                "properties": {
                    "code": {"type": "keyword"},
                    "message": {"type": "text"}
                }
            },
            
            # === AWS CloudTrail Specific Fields ===
            "aws": {
                "properties": {
                    "cloudtrail": {
                        "properties": {
                            "additional_eventdata": {"type": "flattened"},
                            "api_version": {"type": "keyword"},
                            "console_login": {
                                "properties": {
                                    "additional_eventdata": {
                                        "properties": {
                                            "login_to": {"type": "keyword"},
                                            "mfa_used": {"type": "boolean"},
                                            "mobile_version": {"type": "boolean"}
                                        }
                                    }
                                }
                            },
                            "digest": {
                                "properties": {
                                    "end_time": {"type": "date"},
                                    "log_files": {"type": "flattened"},
                                    "newest_event_time": {"type": "date"},
                                    "oldest_event_time": {"type": "date"},
                                    "previous_hash_algorithm": {"type": "keyword"},
                                    "previous_s3_bucket": {"type": "keyword"},
                                    "previous_s3_object": {"type": "keyword"},
                                    "public_key_fingerprint": {"type": "keyword"},
                                    "s3_bucket": {"type": "keyword"},
                                    "s3_object": {"type": "keyword"},
                                    "signature_algorithm": {"type": "keyword"},
                                    "start_time": {"type": "date"}
                                }
                            },
                            "error_code": {"type": "keyword"},
                            "error_message": {"type": "text"},
                            "event_category": {"type": "keyword"},
                            "event_type": {"type": "keyword"},
                            "event_version": {"type": "keyword"},
                            "flattened": {
                                "properties": {
                                    "additional_eventdata": {"type": "flattened"},
                                    "request_parameters": {"type": "flattened"},
                                    "response_elements": {"type": "flattened"},
                                    "service_event_details": {"type": "flattened"}
                                }
                            },
                            "management_event": {"type": "boolean"},
                            "read_only": {"type": "boolean"},
                            "recipient_account_id": {"type": "keyword"},
                            "request_id": {"type": "keyword"},
                            "request_parameters": {"type": "text"},
                            "resources": {
                                "type": "nested",
                                "properties": {
                                    "account_id": {"type": "keyword"},
                                    "arn": {"type": "keyword"},
                                    "type": {"type": "keyword"}
                                }
                            },
                            "response_elements": {"type": "text"},
                            "service_event_details": {"type": "flattened"},
                            "shared_event_id": {"type": "keyword"},
                            "tls_details": {
                                "properties": {
                                    "cipher_suite": {"type": "keyword"},
                                    "client_provided_host_header": {"type": "keyword"},
                                    "tls_version": {"type": "keyword"}
                                }
                            },
                            "user_identity": {
                                "properties": {
                                    "access_key_id": {"type": "keyword"},
                                    "arn": {"type": "keyword"},
                                    "invoked_by": {"type": "keyword"},
                                    "principal_id": {"type": "keyword"},
                                    "session_context": {
                                        "properties": {
                                            "attributes": {
                                                "properties": {
                                                    "creation_date": {"type": "date"},
                                                    "mfa_authenticated": {"type": "keyword"}
                                                }
                                            },
                                            "session_issuer": {
                                                "properties": {
                                                    "account_id": {"type": "keyword"},
                                                    "arn": {"type": "keyword"},
                                                    "principal_id": {"type": "keyword"},
                                                    "type": {"type": "keyword"},
                                                    "user_name": {"type": "keyword"}
                                                }
                                            }
                                        }
                                    },
                                    "type": {"type": "keyword"}
                                }
                            },
                            "vpc_endpoint_id": {"type": "keyword"}
                        }
                    }
                }
            }
        }
    }
}

# ============================================================================
# MITRE ATT&CK MAPPING
# ============================================================================

MITRE_MAPPING = {
    # Discovery (TA0007)
    "ListUsers": {"tactic": "Discovery", "tactic_id": "TA0007", "technique": "Cloud Account", "technique_id": "T1087.004"},
    "ListRoles": {"tactic": "Discovery", "tactic_id": "TA0007", "technique": "Cloud Account", "technique_id": "T1087.004"},
    "ListGroups": {"tactic": "Discovery", "tactic_id": "TA0007", "technique": "Cloud Account", "technique_id": "T1087.004"},
    "ListPolicies": {"tactic": "Discovery", "tactic_id": "TA0007", "technique": "Cloud Account", "technique_id": "T1087.004"},
    "GetAccountAuthorizationDetails": {"tactic": "Discovery", "tactic_id": "TA0007", "technique": "Cloud Account", "technique_id": "T1087.004"},
    "ListBuckets": {"tactic": "Discovery", "tactic_id": "TA0007", "technique": "Cloud Storage Object Discovery", "technique_id": "T1619"},
    "DescribeInstances": {"tactic": "Discovery", "tactic_id": "TA0007", "technique": "Cloud Infrastructure Discovery", "technique_id": "T1580"},
    "DescribeSecurityGroups": {"tactic": "Discovery", "tactic_id": "TA0007", "technique": "Cloud Infrastructure Discovery", "technique_id": "T1580"},
    "DescribeDBInstances": {"tactic": "Discovery", "tactic_id": "TA0007", "technique": "Cloud Infrastructure Discovery", "technique_id": "T1580"},
    
    # Credential Access (TA0006)
    "GetSecretValue": {"tactic": "Credential Access", "tactic_id": "TA0006", "technique": "Credentials from Password Stores", "technique_id": "T1555"},
    "GetPasswordData": {"tactic": "Credential Access", "tactic_id": "TA0006", "technique": "Unsecured Credentials", "technique_id": "T1552.005"},
    "CreateAccessKey": {"tactic": "Credential Access", "tactic_id": "TA0006", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    
    # Persistence (TA0003)
    "CreateUser": {"tactic": "Persistence", "tactic_id": "TA0003", "technique": "Create Cloud Account", "technique_id": "T1136.003"},
    "CreateRole": {"tactic": "Persistence", "tactic_id": "TA0003", "technique": "Account Manipulation", "technique_id": "T1098"},
    "CreateLoginProfile": {"tactic": "Persistence", "tactic_id": "TA0003", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    "UpdateLoginProfile": {"tactic": "Persistence", "tactic_id": "TA0003", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    
    # Privilege Escalation (TA0004)
    "AttachUserPolicy": {"tactic": "Privilege Escalation", "tactic_id": "TA0004", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    "AttachRolePolicy": {"tactic": "Privilege Escalation", "tactic_id": "TA0004", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    "AttachGroupPolicy": {"tactic": "Privilege Escalation", "tactic_id": "TA0004", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    "PutUserPolicy": {"tactic": "Privilege Escalation", "tactic_id": "TA0004", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    "PutRolePolicy": {"tactic": "Privilege Escalation", "tactic_id": "TA0004", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    "PutGroupPolicy": {"tactic": "Privilege Escalation", "tactic_id": "TA0004", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    "AddUserToGroup": {"tactic": "Privilege Escalation", "tactic_id": "TA0004", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    "CreatePolicyVersion": {"tactic": "Privilege Escalation", "tactic_id": "TA0004", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    "SetDefaultPolicyVersion": {"tactic": "Privilege Escalation", "tactic_id": "TA0004", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    "UpdateAssumeRolePolicy": {"tactic": "Privilege Escalation", "tactic_id": "TA0004", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    "PassRole": {"tactic": "Privilege Escalation", "tactic_id": "TA0004", "technique": "Additional Cloud Credentials", "technique_id": "T1098.001"},
    
    # Defense Evasion (TA0005)
    "StopLogging": {"tactic": "Defense Evasion", "tactic_id": "TA0005", "technique": "Impair Defenses", "technique_id": "T1562.008"},
    "DeleteTrail": {"tactic": "Defense Evasion", "tactic_id": "TA0005", "technique": "Impair Defenses", "technique_id": "T1562.008"},
    "UpdateTrail": {"tactic": "Defense Evasion", "tactic_id": "TA0005", "technique": "Impair Defenses", "technique_id": "T1562.008"},
    "PutEventSelectors": {"tactic": "Defense Evasion", "tactic_id": "TA0005", "technique": "Impair Defenses", "technique_id": "T1562.008"},
    "DeleteFlowLogs": {"tactic": "Defense Evasion", "tactic_id": "TA0005", "technique": "Impair Defenses", "technique_id": "T1562.008"},
    "DisableKey": {"tactic": "Defense Evasion", "tactic_id": "TA0005", "technique": "Impair Defenses", "technique_id": "T1562.001"},
    "DeleteAlarms": {"tactic": "Defense Evasion", "tactic_id": "TA0005", "technique": "Impair Defenses", "technique_id": "T1562.001"},
    
    # Exfiltration (TA0010)
    "PutBucketPolicy": {"tactic": "Exfiltration", "tactic_id": "TA0010", "technique": "Transfer Data to Cloud Account", "technique_id": "T1537"},
    "PutBucketAcl": {"tactic": "Exfiltration", "tactic_id": "TA0010", "technique": "Transfer Data to Cloud Account", "technique_id": "T1537"},
    "ModifySnapshotAttribute": {"tactic": "Exfiltration", "tactic_id": "TA0010", "technique": "Transfer Data to Cloud Account", "technique_id": "T1537"},
    "ModifyImageAttribute": {"tactic": "Exfiltration", "tactic_id": "TA0010", "technique": "Transfer Data to Cloud Account", "technique_id": "T1537"},
    "SharedSnapshotCopyInitiated": {"tactic": "Exfiltration", "tactic_id": "TA0010", "technique": "Transfer Data to Cloud Account", "technique_id": "T1537"},
    
    # Execution (TA0002)
    "RunInstances": {"tactic": "Execution", "tactic_id": "TA0002", "technique": "Serverless Execution", "technique_id": "T1648"},
    "SendCommand": {"tactic": "Execution", "tactic_id": "TA0002", "technique": "Cloud Administration Command", "technique_id": "T1651"},
    "StartInstances": {"tactic": "Execution", "tactic_id": "TA0002", "technique": "Serverless Execution", "technique_id": "T1648"},
    "InvokeFunction": {"tactic": "Execution", "tactic_id": "TA0002", "technique": "Serverless Execution", "technique_id": "T1648"},
    
    # Impact (TA0040)
    "DeleteBucket": {"tactic": "Impact", "tactic_id": "TA0040", "technique": "Data Destruction", "technique_id": "T1485"},
    "TerminateInstances": {"tactic": "Impact", "tactic_id": "TA0040", "technique": "Service Stop", "technique_id": "T1489"},
    "DeleteDBInstance": {"tactic": "Impact", "tactic_id": "TA0040", "technique": "Data Destruction", "technique_id": "T1485"},
    
    # Initial Access (TA0001)
    "ConsoleLogin": {"tactic": "Initial Access", "tactic_id": "TA0001", "technique": "Valid Accounts", "technique_id": "T1078.004"},
    "GetFederationToken": {"tactic": "Initial Access", "tactic_id": "TA0001", "technique": "Valid Accounts", "technique_id": "T1078.004"},
    "AssumeRole": {"tactic": "Initial Access", "tactic_id": "TA0001", "technique": "Valid Accounts", "technique_id": "T1078.004"},
    "AssumeRoleWithSAML": {"tactic": "Initial Access", "tactic_id": "TA0001", "technique": "Valid Accounts", "technique_id": "T1078.004"},
    "AssumeRoleWithWebIdentity": {"tactic": "Initial Access", "tactic_id": "TA0001", "technique": "Valid Accounts", "technique_id": "T1078.004"},
}

# ============================================================================
# EVENT TYPE CATEGORIZATION (matches Elastic's logic)
# ============================================================================

def get_event_type(event_name: str, error_code: str = None) -> List[str]:
    """Categorize event into ECS event.type values"""
    types = []
    
    # Map based on API action prefix
    if event_name.startswith(("Create", "Put", "Add", "Attach", "Enable", "Register", "Allocate")):
        types.append("creation")
    elif event_name.startswith(("Delete", "Remove", "Detach", "Disable", "Deregister", "Release", "Terminate")):
        types.append("deletion")
    elif event_name.startswith(("Update", "Modify", "Set", "Change")):
        types.append("change")
    elif event_name.startswith(("Get", "Describe", "List", "Lookup", "Search")):
        types.append("info")
    elif event_name.startswith(("Start", "Run", "Invoke", "Execute")):
        types.append("start")
    elif event_name.startswith(("Stop", "Cancel", "Abort")):
        types.append("end")
    elif event_name in ("ConsoleLogin", "AssumeRole", "GetFederationToken"):
        types.append("start")
    
    # Add access type for read operations
    if event_name.startswith(("Get", "Describe", "List", "Lookup")):
        types.append("access")
    
    # Add error indicator
    if error_code:
        types.append("error")
    
    return types if types else ["info"]


def get_event_category(event_source: str, event_name: str) -> List[str]:
    """Categorize event into ECS event.category values"""
    categories = []
    
    # Service-based categorization
    service = event_source.replace(".amazonaws.com", "")
    
    if service in ("iam", "sts", "sso", "cognito-idp"):
        categories.append("iam")
        if event_name in ("ConsoleLogin", "AssumeRole", "GetFederationToken"):
            categories.append("authentication")
    elif service in ("s3", "glacier"):
        categories.append("file")
    elif service in ("ec2", "ecs", "eks", "lambda"):
        categories.append("host")
        categories.append("process")
    elif service in ("rds", "dynamodb", "redshift", "elasticache"):
        categories.append("database")
    elif service in ("cloudtrail", "config", "cloudwatch", "guardduty"):
        categories.append("configuration")
    elif service in ("vpc", "elb", "route53", "cloudfront", "apigateway"):
        categories.append("network")
    elif service in ("kms", "secretsmanager", "acm"):
        categories.append("configuration")
    
    return categories if categories else ["api"]


# ============================================================================
# TRANSFORM FUNCTION
# ============================================================================

def transform_cloudtrail_event(raw: Dict[str, Any], scenario_id: str = None) -> Dict[str, Any]:
    """
    Transform CloudTrail event to Elastic ECS format.
    Matches: https://www.elastic.co/docs/reference/integrations/aws/cloudtrail
    """
    
    # Extract common fields
    user_identity = raw.get("userIdentity") or {}
    request_params = raw.get("requestParameters")
    response_elements = raw.get("responseElements")
    event_name = raw.get("eventName", "")
    event_source = raw.get("eventSource", "")
    error_code = raw.get("errorCode")
    error_message = raw.get("errorMessage")
    source_ip = raw.get("sourceIPAddress")
    user_agent = raw.get("userAgent")
    
    # Extract service name
    service_name = event_source.replace(".amazonaws.com", "") if event_source else None
    
    # Extract user information
    username = user_identity.get("userName")
    principal_id = user_identity.get("principalId")
    user_arn = user_identity.get("arn")
    user_type = user_identity.get("type")
    access_key_id = user_identity.get("accessKeyId")
    
    # Try to extract username from ARN if not directly available
    if not username and user_arn:
        arn_match = re.search(r'(?:user|assumed-role)/([^/]+)(?:/|$)', user_arn)
        if arn_match:
            username = arn_match.group(1)
    
    # Extract target user (for events like CreateUser, AttachUserPolicy)
    target_user = None
    target_role = None
    target_group = None
    if request_params:
        target_user = request_params.get("userName")
        target_role = request_params.get("roleName")
        target_group = request_params.get("groupName")
    
    # Build related.user array
    related_users = []
    if username:
        related_users.append(username)
    if target_user and target_user not in related_users:
        related_users.append(target_user)
    if target_role and target_role not in related_users:
        related_users.append(target_role)
    
    # Build related.ip array
    related_ips = []
    if source_ip and source_ip not in ("AWS Internal", "amazonaws.com"):
        related_ips.append(source_ip)
    
    # Get MITRE mapping if available
    mitre = MITRE_MAPPING.get(event_name)
    
    # Build the ECS document
    doc = {
        # === Timestamp ===
        "@timestamp": raw.get("eventTime"),
        
        # === Message ===
        "message": f"{event_name} by {username or user_type or 'unknown'} in {raw.get('awsRegion', 'unknown')}",
        
        # === ECS Event Fields ===
        "event": {
            "action": event_name,
            "category": get_event_category(event_source, event_name),
            "created": datetime.utcnow().isoformat() + "Z",
            "dataset": "aws.cloudtrail",
            "id": raw.get("eventID"),
            "ingested": datetime.utcnow().isoformat() + "Z",
            "kind": "event",
            "module": "aws",
            "outcome": "failure" if error_code else "success",
            "provider": event_source,
            "type": get_event_type(event_name, error_code)
        },
        
        # === ECS Cloud Fields ===
        "cloud": {
            "account": {
                "id": user_identity.get("accountId") or raw.get("recipientAccountId")
            },
            "provider": "aws",
            "region": raw.get("awsRegion"),
            "service": {
                "name": service_name
            }
        },
        
        # === ECS User Fields ===
        "user": {
            "id": principal_id,
            "name": username
        },
        
        # === ECS Source Fields ===
        "source": {},
        
        # === ECS User Agent Fields ===
        "user_agent": {
            "original": user_agent
        } if user_agent else None,
        
        # === ECS Related Fields ===
        "related": {
            "user": related_users if related_users else None,
            "ip": related_ips if related_ips else None
        },
        
        # === ECS Error Fields ===
        "error": {
            "code": error_code,
            "message": error_message
        } if error_code else None,
        
        # === AWS CloudTrail Specific Fields ===
        "aws": {
            "cloudtrail": {
                "additional_eventdata": raw.get("additionalEventData"),
                "api_version": raw.get("apiVersion"),
                "error_code": error_code,
                "error_message": error_message,
                "event_category": raw.get("eventCategory"),
                "event_type": raw.get("eventType"),
                "event_version": raw.get("eventVersion"),
                "flattened": {
                    "request_parameters": request_params,
                    "response_elements": response_elements,
                    "additional_eventdata": raw.get("additionalEventData"),
                    "service_event_details": raw.get("serviceEventDetails")
                },
                "management_event": raw.get("managementEvent"),
                "read_only": raw.get("readOnly"),
                "recipient_account_id": raw.get("recipientAccountId"),
                "request_id": raw.get("requestID"),
                "request_parameters": json.dumps(request_params) if request_params else None,
                "resources": raw.get("resources"),
                "response_elements": json.dumps(response_elements) if response_elements else None,
                "service_event_details": raw.get("serviceEventDetails"),
                "shared_event_id": raw.get("sharedEventId"),
                "tls_details": raw.get("tlsDetails"),
                "user_identity": {
                    "access_key_id": access_key_id,
                    "arn": user_arn,
                    "invoked_by": user_identity.get("invokedBy"),
                    "principal_id": principal_id,
                    "session_context": user_identity.get("sessionContext"),
                    "type": user_type
                },
                "vpc_endpoint_id": raw.get("vpcEndpointId")
            }
        },
        
        # === Tags ===
        "tags": ["aws", "cloudtrail"]
    }
    
    # Add source IP if valid
    if source_ip and source_ip not in ("AWS Internal", "amazonaws.com"):
        doc["source"] = {
            "address": source_ip,
            "ip": source_ip
        }
    
    # Add target user if present
    if target_user or target_role:
        doc["user"]["target"] = {}
        if target_user:
            doc["user"]["target"]["name"] = target_user
        if target_role:
            doc["user"]["target"]["group"] = {"name": target_role}
        if target_group:
            doc["user"]["target"]["group"] = {"name": target_group}
    
    # Add MITRE threat fields if mapped
    if mitre:
        doc["threat"] = {
            "framework": "MITRE ATT&CK",
            "tactic": {
                "id": mitre["tactic_id"],
                "name": mitre["tactic"],
                "reference": f"https://attack.mitre.org/tactics/{mitre['tactic_id']}/"
            },
            "technique": {
                "id": mitre["technique_id"],
                "name": mitre["technique"],
                "reference": f"https://attack.mitre.org/techniques/{mitre['technique_id'].replace('.', '/')}/"
            }
        }
    
    # Add scenario ID for HaresHunter
    if scenario_id:
        doc["labels"] = {"hareshunter_scenario": scenario_id}
        doc["tags"].append(f"scenario:{scenario_id}")
    
    # Clean up None values
    return clean_dict(doc)


def clean_dict(d: Any) -> Any:
    """Recursively remove None values and empty dicts/lists"""
    if isinstance(d, dict):
        cleaned = {}
        for k, v in d.items():
            cleaned_v = clean_dict(v)
            if cleaned_v is not None and cleaned_v != {} and cleaned_v != []:
                cleaned[k] = cleaned_v
        return cleaned if cleaned else None
    elif isinstance(d, list):
        cleaned = [clean_dict(item) for item in d if clean_dict(item) is not None]
        return cleaned if cleaned else None
    else:
        return d


# ============================================================================
# INGESTION FUNCTIONS
# ============================================================================

def create_index_template():
    """Create the index template"""
    try:
        es.indices.put_template(name="logs-aws-cloudtrail", body=INDEX_TEMPLATE)
        print("✓ Index template 'logs-aws-cloudtrail' created")
    except Exception as e:
        print(f"✗ Failed to create template: {e}")


def process_file(filepath: Path) -> List[Dict]:
    """Process a single CloudTrail JSON file"""
    with open(filepath, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    # Handle CloudTrail's Records array format
    if isinstance(data, dict) and "Records" in data:
        events = data["Records"]
    elif isinstance(data, list):
        events = data
    else:
        events = [data]
    
    # Use parent directory as scenario ID
    scenario_id = filepath.parent.name
    
    return [transform_cloudtrail_event(e, scenario_id) for e in events if e]


def ingest_directory(input_dir: str):
    """Ingest all CloudTrail files from a directory"""
    input_path = Path(input_dir)
    
    if not input_path.exists():
        print(f"✗ Directory not found: {input_dir}")
        return
    
    json_files = list(input_path.glob("**/*.json"))
    print(f"Found {len(json_files)} JSON files\n")
    
    total_events = 0
    total_success = 0
    total_failed = 0
    
    for json_file in json_files:
        try:
            docs = process_file(json_file)
            
            if not docs:
                print(f"  ⚠ {json_file.name}: No events")
                continue
            
            # Prepare bulk actions
            actions = []
            for doc in docs:
                ts = doc.get("@timestamp", "")[:10] if doc.get("@timestamp") else datetime.now().strftime("%Y-%m-%d")
                date_suffix = ts.replace("-", ".")
                index_name = f"{INDEX_PREFIX}-{date_suffix}"
                
                actions.append({
                    "_index": index_name,
                    "_source": doc
                })
            
            # Bulk ingest
            success, failed = helpers.bulk(
                es, 
                actions, 
                stats_only=True, 
                raise_on_error=False
            )
            
            total_events += len(docs)
            total_success += success
            total_failed += failed
            
            status = "✓" if failed == 0 else "⚠"
            print(f"  {status} {json_file.name}: {success} ingested, {failed} failed")
            
        except json.JSONDecodeError as e:
            print(f"  ✗ {json_file.name}: Invalid JSON - {e}")
        except Exception as e:
            print(f"  ✗ {json_file.name}: {e}")
    
    print(f"\n{'='*50}")
    print(f"Total events processed: {total_events}")
    print(f"Successfully ingested:  {total_success}")
    print(f"Failed:                 {total_failed}")


def verify_ingestion():
    """Verify the ingestion"""
    print(f"\n{'='*50}")
    print("VERIFICATION")
    print('='*50)
    
    # Refresh indices
    try:
        es.indices.refresh(index=f"{INDEX_PREFIX}-*")
    except:
        pass
    
    # Count documents
    try:
        count_result = es.count(index=f"{INDEX_PREFIX}-*")
        print(f"\nTotal documents: {count_result['count']}")
    except Exception as e:
        print(f"No indices found: {e}")
        return
    
    # List indices
    try:
        indices = es.cat.indices(index=f"{INDEX_PREFIX}-*", format="json", s="index")
        print(f"\nIndices created:")
        for idx in indices:
            print(f"  {idx['index']}: {idx['docs.count']} docs, {idx['store.size']}")
    except:
        pass
    
    # Sample events by category
    print(f"\nSample events by service:")
    try:
        agg_result = es.search(
            index=f"{INDEX_PREFIX}-*",
            body={
                "size": 0,
                "aggs": {
                    "by_service": {
                        "terms": {"field": "cloud.service.name", "size": 10}
                    }
                }
            }
        )
        for bucket in agg_result["aggregations"]["by_service"]["buckets"]:
            print(f"  {bucket['key']}: {bucket['doc_count']} events")
    except:
        pass
    
    # Sample events with MITRE mapping
    print(f"\nEvents with MITRE ATT&CK mapping:")
    try:
        mitre_result = es.search(
            index=f"{INDEX_PREFIX}-*",
            body={
                "size": 0,
                "query": {"exists": {"field": "threat.technique.id"}},
                "aggs": {
                    "by_technique": {
                        "terms": {"field": "threat.technique.id", "size": 10}
                    }
                }
            }
        )
        for bucket in mitre_result["aggregations"]["by_technique"]["buckets"]:
            print(f"  {bucket['key']}: {bucket['doc_count']} events")
    except:
        pass
    
    # Recent events sample
    print(f"\nRecent events:")
    try:
        recent = es.search(
            index=f"{INDEX_PREFIX}-*",
            body={
                "size": 5,
                "sort": [{"@timestamp": {"order": "desc"}}],
                "query": {"match_all": {}}
            }
        )
        for hit in recent["hits"]["hits"]:
            doc = hit["_source"]
            ts = doc.get("@timestamp", "?")[:19]
            action = doc.get("event", {}).get("action", "?")
            user = doc.get("user", {}).get("name", "?")
            outcome = doc.get("event", {}).get("outcome", "?")
            service = doc.get("cloud", {}).get("service", {}).get("name", "?")
            print(f"  [{ts}] {service}.{action} by {user} ({outcome})")
    except:
        pass


# ============================================================================
# MAIN
# ============================================================================

def main():
    import sys
    
    print("="*60)
    print("CloudTrail → Elasticsearch (Elastic ECS-compliant)")
    print("="*60)
    
    if len(sys.argv) < 2:
        print("\nUsage: python ingest_cloudtrail_ecs.py <cloudtrail_directory>")
        print("Example: python ingest_cloudtrail_ecs.py ./aws_dataset/CloudTrail")
        sys.exit(1)
    
    input_dir = sys.argv[1]
    
    # Step 1: Create template
    print("\n[1/3] Creating index template...")
    create_index_template()
    
    # Step 2: Ingest
    print(f"\n[2/3] Processing files from: {input_dir}")
    ingest_directory(input_dir)
    
    # Step 3: Verify
    print(f"\n[3/3] Verifying ingestion...")
    verify_ingestion()
    
    print(f"\n{'='*60}")
    print("DONE! Query your data with:")
    print(f"  Index pattern: {INDEX_PREFIX}-*")
    print("  Example: event.action:CreateUser AND event.outcome:success")
    print("="*60)


if __name__ == "__main__":
    main()
