"""
Check 6.4: Ensure no security groups allow ingress from ::/0 to remote server administration ports (Automated)
CIS AWS Foundations Benchmark
"""

import boto3
from botocore.exceptions import ClientError
import os
from dotenv import load_dotenv

load_dotenv()

# Remote server administration ports
ADMIN_PORTS = {
    22: 'SSH',
    3389: 'RDP',
    5985: 'WinRM-HTTP',
    5986: 'WinRM-HTTPS'
}

def check_ipv6_rule(rule, port):
    """Check if a rule allows IPv6 access (::/0) to a specific port"""
    if 'Ipv6Ranges' not in rule:
        return False
    
    for ipv6_range in rule['Ipv6Ranges']:
        if ipv6_range.get('CidrIpv6') == '::/0':
            # Check if this rule covers the port
            from_port = rule.get('FromPort', 0)
            to_port = rule.get('ToPort', 65535)
            
            # Handle -1 protocol (all)
            if rule.get('IpProtocol') == '-1':
                return True
            
            # Check if port is in range
            if from_port <= port <= to_port:
                return True
    
    return False

def run():
    """Check all security groups for IPv6 ingress rules allowing admin ports from ::/0"""
    try:
        ec2_client = boto3.client(
            'ec2',
            aws_access_key_id=os.getenv('AWS_ACCESS_KEY_ID'),
            aws_secret_access_key=os.getenv('AWS_SECRET_ACCESS_KEY'),
            region_name=os.getenv('AWS_DEFAULT_REGION')
        )
        
        # Get all security groups
        response = ec2_client.describe_security_groups()
        security_groups = response['SecurityGroups']
        
        violations = []
        
        for sg in security_groups:
            sg_violations = []
            
            # Check each ingress rule
            for rule in sg.get('IpPermissions', []):
                for port, port_name in ADMIN_PORTS.items():
                    if check_ipv6_rule(rule, port):
                        sg_violations.append({
                            'port': port,
                            'port_name': port_name,
                            'protocol': rule.get('IpProtocol', 'unknown'),
                            'from_port': rule.get('FromPort', 'N/A'),
                            'to_port': rule.get('ToPort', 'N/A'),
                            'description': rule.get('Ipv6Ranges', [{}])[0].get('Description', 'No description')
                        })
            
            if sg_violations:
                violations.append({
                    'sg_id': sg['GroupId'],
                    'sg_name': sg.get('GroupName', 'N/A'),
                    'vpc_id': sg.get('VpcId', 'EC2-Classic'),
                    'description': sg.get('Description', 'No description'),
                    'violations': sg_violations
                })
        
        # Build result
        if violations:
            violation_count = sum(len(v['violations']) for v in violations)
            return {
                'status': 'FAIL',
                'message': f'Found {len(violations)} security group(s) with {violation_count} IPv6 (::/0) rule(s) exposing admin ports',
                'details': violations
            }
        else:
            return {
                'status': 'PASS',
                'message': f'No security groups allow IPv6 ingress from ::/0 to admin ports. Checked {len(security_groups)} security group(s).',
                'details': []
            }
            
    except ClientError as e:
        error_code = e.response['Error']['Code']
        if error_code in ['UnauthorizedOperation', 'AccessDenied']:
            return {
                'status': 'WARNING',
                'message': 'Insufficient permissions to check security groups',
                'details': []
            }
        else:
            return {
                'status': 'WARNING',
                'message': f'Error checking security groups: {e.response["Error"]["Message"]}',
                'details': []
            }
    except Exception as e:
        return {
            'status': 'WARNING',
            'message': f'Error: {str(e)}',
            'details': []
        }