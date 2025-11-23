"""
Check 6.2: Ensure no Network ACLs allow ingress from 0.0.0.0/0 to remote server administration ports
CIS AWS Foundations Benchmark
"""

import boto3
from botocore.exceptions import ClientError
import os
from dotenv import load_dotenv

load_dotenv()

ADMIN_PORTS = [22, 3389, 5985, 5986] 

def run():
   
    ec2_client = boto3.client(
        'ec2',
        aws_access_key_id=os.getenv('AWS_ACCESS_KEY_ID'),
        aws_secret_access_key=os.getenv('AWS_SECRET_ACCESS_KEY'),
        region_name=os.getenv('AWS_DEFAULT_REGION')
    )
    
    try:
        # Get all Network ACLs
        response = ec2_client.describe_network_acls()
        nacls = response['NetworkAcls']
        
        vulnerable_nacls = []
        
        for nacl in nacls:
            nacl_id = nacl['NetworkAclId']
            vpc_id = nacl['VpcId']
            
            # Check ingress rules
            violations = check_nacl_rules(nacl)
            
            if violations:
                vulnerable_nacls.append({
                    'nacl_id': nacl_id,
                    'vpc_id': vpc_id,
                    'violations': violations
                })
        
        if not vulnerable_nacls:
            return {
                'status': 'PASS',
                'message': 'No Network ACLs allow unrestricted ingress to admin ports',
                'details': []
            }
        else:
            return {
                'status': 'FAIL',
                'message': f'Found {len(vulnerable_nacls)} Network ACL(s) with unrestricted admin port access',
                'details': vulnerable_nacls
            }
            
    except ClientError as e:
        return {
            'status': 'WARNING',
            'message': f'Unable to check Network ACLs: {e.response["Error"]["Message"]}',
            'details': []
        }
    except Exception as e:
        return {
            'status': 'WARNING',
            'message': f'Error: {str(e)}',
            'details': []
        }

def check_nacl_rules(nacl):
   
    violations = []
    
    for entry in nacl['Entries']:
        # Only check ingress rules (Egress=False)
        if entry['Egress']:
            continue
        
        # Only check ALLOW rules
        if entry['RuleAction'] != 'allow':
            continue
        
        # Check if source is 0.0.0.0/0
        if entry.get('CidrBlock') != '0.0.0.0/0':
            continue
        
        # Check if rule applies to admin ports
        rule_number = entry['RuleNumber']
        protocol = entry['Protocol']
        
        # Protocol -1 means all protocols
        if protocol == '-1':
            violations.append({
                'rule_number': rule_number,
                'protocol': 'ALL',
                'port_range': 'ALL',
                'cidr': '0.0.0.0/0'
            })
            continue
        
        # Protocol 6 = TCP, 17 = UDP
        if protocol in ['6', '17']:
            port_from = entry.get('PortRange', {}).get('From')
            port_to = entry.get('PortRange', {}).get('To')
            
            if port_from is None or port_to is None:
                continue
            
            # Check if any admin port falls in this range
            for admin_port in ADMIN_PORTS:
                if port_from <= admin_port <= port_to:
                    violations.append({
                        'rule_number': rule_number,
                        'protocol': 'TCP' if protocol == '6' else 'UDP',
                        'port_range': f'{port_from}-{port_to}' if port_from != port_to else str(port_from),
                        'admin_port': admin_port,
                        'cidr': '0.0.0.0/0'
                    })
                    break
    
    return violations

