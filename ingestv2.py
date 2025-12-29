#!/usr/bin/env python3
"""
CloudTrail → Elasticsearch (Fixed IP handling)
"""

import json
import re
from pathlib import Path
from datetime import datetime
from elasticsearch import Elasticsearch, helpers

ES_HOST = "http://localhost:9200"
INDEX_PREFIX = "cloudtrail-aws"

es = Elasticsearch([ES_HOST])

# Simplified template - use keyword for IP to avoid type errors
INDEX_TEMPLATE = {
    "index_patterns": [f"{INDEX_PREFIX}-*"],
    "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 0,
        "index.mapping.total_fields.limit": 2000
    },
    "mappings": {
        "dynamic": True,
        "dynamic_templates": [
            {
                "strings_as_keywords": {
                    "match_mapping_type": "string",
                    "mapping": {"type": "keyword", "ignore_above": 1024}
                }
            }
        ],
        "properties": {
            "@timestamp": {"type": "date"},
            "message": {"type": "text"},
            "event": {
                "properties": {
                    "action": {"type": "keyword"},
                    "category": {"type": "keyword"},
                    "dataset": {"type": "keyword"},
                    "id": {"type": "keyword"},
                    "kind": {"type": "keyword"},
                    "module": {"type": "keyword"},
                    "outcome": {"type": "keyword"},
                    "provider": {"type": "keyword"},
                    "type": {"type": "keyword"}
                }
            },
            "cloud": {
                "properties": {
                    "account": {"properties": {"id": {"type": "keyword"}}},
                    "provider": {"type": "keyword"},
                    "region": {"type": "keyword"},
                    "service": {"properties": {"name": {"type": "keyword"}}}
                }
            },
            "source": {
                "properties": {
                    "address": {"type": "keyword"},
                    "ip": {"type": "keyword"}  # Changed from ip to keyword
                }
            },
            "user": {
                "properties": {
                    "id": {"type": "keyword"},
                    "name": {"type": "keyword"},
                    "target": {
                        "properties": {
                            "name": {"type": "keyword"},
                            "group": {"properties": {"name": {"type": "keyword"}}}
                        }
                    }
                }
            },
            "user_agent": {
                "properties": {
                    "original": {"type": "keyword"}
                }
            },
            "related": {
                "properties": {
                    "user": {"type": "keyword"},
                    "ip": {"type": "keyword"}  # Changed from ip to keyword
                }
            },
            "error": {
                "properties": {
                    "code": {"type": "keyword"},
                    "message": {"type": "text"}
                }
            },
            "threat": {
                "properties": {
                    "framework": {"type": "keyword"},
                    "tactic": {
                        "properties": {
                            "id": {"type": "keyword"},
                            "name": {"type": "keyword"}
                        }
                    },
                    "technique": {
                        "properties": {
                            "id": {"type": "keyword"},
                            "name": {"type": "keyword"}
                        }
                    }
                }
            },
            "aws": {
                "properties": {
                    "cloudtrail": {
                        "properties": {
                            "error_code": {"type": "keyword"},
                            "error_message": {"type": "text"},
                            "event_type": {"type": "keyword"},
                            "event_version": {"type": "keyword"},
                            "read_only": {"type": "boolean"},
                            "recipient_account_id": {"type": "keyword"},
                            "request_id": {"type": "keyword"},
                            "request_parameters": {"type": "flattened"},
                            "response_elements": {"type": "flattened"},
                            "user_identity": {
                                "properties": {
                                    "access_key_id": {"type": "keyword"},
                                    "arn": {"type": "keyword"},
                                    "invoked_by": {"type": "keyword"},
                                    "principal_id": {"type": "keyword"},
                                    "type": {"type": "keyword"}
                                }
                            }
                        }
                    }
                }
            },
            "labels": {"type": "object", "dynamic": True},
            "tags": {"type": "keyword"}
        }
    }
}

MITRE_MAPPING = {
    "CreateUser": ("Persistence", "TA0003", "Create Cloud Account", "T1136.003"),
    "CreateAccessKey": ("Credential Access", "TA0006", "Additional Cloud Credentials", "T1098.001"),
    "AttachUserPolicy": ("Privilege Escalation", "TA0004", "Additional Cloud Credentials", "T1098.001"),
    "AttachRolePolicy": ("Privilege Escalation", "TA0004", "Additional Cloud Credentials", "T1098.001"),
    "PutUserPolicy": ("Privilege Escalation", "TA0004", "Additional Cloud Credentials", "T1098.001"),
    "StopLogging": ("Defense Evasion", "TA0005", "Impair Defenses", "T1562.008"),
    "DeleteTrail": ("Defense Evasion", "TA0005", "Impair Defenses", "T1562.008"),
    "UpdateTrail": ("Defense Evasion", "TA0005", "Impair Defenses", "T1562.008"),
    "ListUsers": ("Discovery", "TA0007", "Cloud Account", "T1087.004"),
    "ListRoles": ("Discovery", "TA0007", "Cloud Account", "T1087.004"),
    "ListBuckets": ("Discovery", "TA0007", "Cloud Storage Object Discovery", "T1619"),
    "GetPasswordData": ("Credential Access", "TA0006", "Unsecured Credentials", "T1552.005"),
    "PutBucketPolicy": ("Exfiltration", "TA0010", "Transfer Data to Cloud Account", "T1537"),
    "ConsoleLogin": ("Initial Access", "TA0001", "Valid Accounts", "T1078.004"),
    "AssumeRole": ("Initial Access", "TA0001", "Valid Accounts", "T1078.004"),
}


def is_valid_ip(ip_str):
    """Check if string is a valid IP address"""
    if not ip_str:
        return False
    # Quick regex check for IPv4
    ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    if re.match(ipv4_pattern, ip_str):
        parts = ip_str.split('.')
        return all(0 <= int(p) <= 255 for p in parts)
    # Basic IPv6 check
    if ':' in ip_str:
        return True
    return False


def transform(raw, scenario_id=None):
    """Transform CloudTrail event to ECS"""
    
    user_identity = raw.get("userIdentity") or {}
    event_name = raw.get("eventName", "")
    event_source = raw.get("eventSource", "")
    error_code = raw.get("errorCode")
    source_ip = raw.get("sourceIPAddress")
    
    # Extract service name
    service = event_source.replace(".amazonaws.com", "") if event_source else None
    
    # Extract username
    username = user_identity.get("userName")
    if not username and user_identity.get("arn"):
        match = re.search(r'(?:user|assumed-role)/([^/]+)', user_identity.get("arn", ""))
        if match:
            username = match.group(1)
    
    # Extract target (for CreateUser, AttachPolicy, etc.)
    req_params = raw.get("requestParameters") or {}
    target_user = req_params.get("userName") if isinstance(req_params, dict) else None
    target_role = req_params.get("roleName") if isinstance(req_params, dict) else None
    
    # Build document
    doc = {
        "@timestamp": raw.get("eventTime"),
        "message": f"{event_name} in {raw.get('awsRegion', 'unknown')}",
        "tags": ["aws", "cloudtrail"],
        
        "event": {
            "action": event_name,
            "category": ["iam"] if service in ("iam", "sts") else ["api"],
            "dataset": "aws.cloudtrail",
            "id": raw.get("eventID"),
            "kind": "event",
            "module": "aws",
            "outcome": "failure" if error_code else "success",
            "provider": event_source,
            "type": ["info"]
        },
        
        "cloud": {
            "account": {"id": user_identity.get("accountId") or raw.get("recipientAccountId")},
            "provider": "aws",
            "region": raw.get("awsRegion"),
            "service": {"name": service}
        },
        
        "user": {
            "id": user_identity.get("principalId"),
            "name": username
        },
        
        "aws": {
            "cloudtrail": {
                "error_code": error_code,
                "error_message": raw.get("errorMessage"),
                "event_type": raw.get("eventType"),
                "event_version": raw.get("eventVersion"),
                "read_only": raw.get("readOnly"),
                "recipient_account_id": raw.get("recipientAccountId"),
                "request_id": raw.get("requestID"),
                "request_parameters": req_params if isinstance(req_params, dict) else None,
                "response_elements": raw.get("responseElements") if isinstance(raw.get("responseElements"), dict) else None,
                "user_identity": {
                    "access_key_id": user_identity.get("accessKeyId"),
                    "arn": user_identity.get("arn"),
                    "invoked_by": user_identity.get("invokedBy"),
                    "principal_id": user_identity.get("principalId"),
                    "type": user_identity.get("type")
                }
            }
        }
    }
    
    # Only add source.ip if it's a valid IP
    if source_ip and is_valid_ip(source_ip):
        doc["source"] = {"ip": source_ip, "address": source_ip}
        doc["related"] = {"ip": [source_ip]}
    elif source_ip:
        # Store non-IP values in a different field
        doc["source"] = {"address": source_ip}
    
    # Add related.user
    related_users = [u for u in [username, target_user, target_role] if u]
    if related_users:
        if "related" not in doc:
            doc["related"] = {}
        doc["related"]["user"] = related_users
    
    # Add target user
    if target_user or target_role:
        doc["user"]["target"] = {}
        if target_user:
            doc["user"]["target"]["name"] = target_user
        if target_role:
            doc["user"]["target"]["group"] = {"name": target_role}
    
    # Add user agent
    if raw.get("userAgent"):
        doc["user_agent"] = {"original": raw.get("userAgent")}
    
    # Add error fields
    if error_code:
        doc["error"] = {"code": error_code, "message": raw.get("errorMessage")}
    
    # Add MITRE mapping
    if event_name in MITRE_MAPPING:
        tactic, tactic_id, technique, technique_id = MITRE_MAPPING[event_name]
        doc["threat"] = {
            "framework": "MITRE ATT&CK",
            "tactic": {"id": tactic_id, "name": tactic},
            "technique": {"id": technique_id, "name": technique}
        }
    
    # Add scenario label
    if scenario_id:
        doc["labels"] = {"scenario": scenario_id}
        doc["tags"].append(f"scenario:{scenario_id}")
    
    # Clean None values
    return clean(doc)


def clean(d):
    """Remove None values recursively"""
    if isinstance(d, dict):
        return {k: clean(v) for k, v in d.items() if v is not None and v != {} and v != []}
    elif isinstance(d, list):
        return [clean(x) for x in d if x is not None]
    return d


def delete_existing_indices():
    """Delete existing indices to avoid mapping conflicts"""
    try:
        es.indices.delete(index=f"{INDEX_PREFIX}-*", ignore=[404])
        print("✓ Deleted existing indices")
    except Exception as e:
        print(f"⚠ Could not delete indices: {e}")


def create_template():
    """Create index template"""
    try:
        # Delete old template if exists
        es.indices.delete_template(name="logs-aws-cloudtrail", ignore=[404])
        es.indices.put_template(name="logs-aws-cloudtrail", body=INDEX_TEMPLATE)
        print("✓ Index template created")
    except Exception as e:
        print(f"✗ Template error: {e}")


def ingest(directory):
    """Ingest CloudTrail files"""
    
    path = Path(directory)
    files = list(path.glob("**/*.json"))
    print(f"Found {len(files)} files\n")
    
    total = 0
    success = 0
    failed = 0
    errors_sample = []
    
    for f in files:
        try:
            data = json.loads(f.read_text())
            events = data.get("Records", [data] if isinstance(data, dict) else data)
            scenario = f.parent.name
            
            actions = []
            for e in events:
                doc = transform(e, scenario)
                ts = doc.get("@timestamp", "")[:10] if doc.get("@timestamp") else "2023.01.01"
                idx = f"{INDEX_PREFIX}-{ts.replace('-', '.')}"
                actions.append({"_index": idx, "_op_type": "create", "_source": doc})
            
            # Bulk with error details
            ok, errs = helpers.bulk(
                es, actions, 
                stats_only=False,
                raise_on_error=False,
                raise_on_exception=False
            )
            
            file_success = ok if isinstance(ok, int) else len(actions)
            file_failed = len(errs) if errs else 0
            
            total += len(actions)
            success += file_success
            failed += file_failed
            
            # Capture error samples
            if errs and len(errors_sample) < 3:
                errors_sample.extend(errs[:2])
            
            status = "✓" if file_failed == 0 else "⚠"
            print(f"  {status} {f.name}: {file_success} ok, {file_failed} failed")
            
        except Exception as e:
            print(f"  ✗ {f.name}: {e}")
    
    print(f"\n{'='*50}")
    print(f"Total: {total}, Success: {success}, Failed: {failed}")
    
    # Show error samples
    if errors_sample:
        print(f"\nSample errors:")
        for err in errors_sample[:3]:
            if isinstance(err, dict):
                print(f"  - {err.get('index', {}).get('error', {}).get('reason', err)}")
            else:
                print(f"  - {err}")


def verify():
    """Verify ingestion"""
    try:
        es.indices.refresh(index=f"{INDEX_PREFIX}-*")
        count = es.count(index=f"{INDEX_PREFIX}-*")
        print(f"\nDocuments indexed: {count['count']}")
        
        # Sample
        result = es.search(index=f"{INDEX_PREFIX}-*", body={"size": 3})
        print("\nSample events:")
        for hit in result["hits"]["hits"]:
            d = hit["_source"]
            print(f"  [{d.get('@timestamp', '?')[:19]}] {d.get('event',{}).get('action','?')} - {d.get('event',{}).get('outcome','?')}")
    except Exception as e:
        print(f"Verification error: {e}")


if __name__ == "__main__":
    import sys
    
    print("="*50)
    print("CloudTrail Ingestion (Fixed)")
    print("="*50)
    
    directory = sys.argv[1] if len(sys.argv) > 1 else "./aws_dataset/CloudTrail"
    
    print("\n[1] Deleting existing indices...")
    delete_existing_indices()
    
    print("\n[2] Creating template...")
    create_template()
    
    print(f"\n[3] Ingesting from {directory}...")
    ingest(directory)
    
    print("\n[4] Verifying...")
    verify()