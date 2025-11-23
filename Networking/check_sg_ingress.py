"""
Check 6.3: Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports
CIS AWS Foundations Benchmark
"""

import boto3
from botocore.exceptions import ClientError
import os
from dotenv import load_dotenv

load_dotenv()

# Remote server administration ports
ADMIN_PORTS = [22, 3389, 5985, 5986]  # SSH, RDP, WinRM, WinRM-HTTPS

def run():
    ec2_client = boto3.client(
        'ec2',
        aws_access_key_id=os.getenv('AWS_ACCESS_KEY_ID'),
        aws_secret_access_key=os.getenv('AWS_SECRET_ACCESS_KEY'),
        region_name=os.getenv('AWS_DEFAULT_REGION')
    )
    
    try:
        # Get all Security Groups
        response = ec2_client.describe_security_groups()
        security_groups = response['SecurityGroups']
        
        vulnerable_sgs = []
        
        for sg in security_groups:
            sg_id = sg['GroupId']
            sg_name = sg['GroupName']
            vpc_id = sg.get('VpcId', 'EC2-Classic')
            
            # Check ingress rules
            violations = check_sg_rules(sg)
            
            if violations:
                vulnerable_sgs.append({
                    'sg_id': sg_id,
                    'sg_name': sg_name,
                    'vpc_id': vpc_id,
                    'violations': violations
                })
        
        if not vulnerable_sgs:
            return {
                'status': 'PASS',
                'message': 'No Security Groups allow unrestricted ingress to admin ports',
                'details': []
            }
        else:
            return {
                'status': 'FAIL',
                'message': f'Found {len(vulnerable_sgs)} Security Group(s) with unrestricted admin port access',
                'details': vulnerable_sgs
            }
            
    except ClientError as e:
        return {
            'status': 'WARNING',
            'message': f'Unable to check Security Groups: {e.response["Error"]["Message"]}',
            'details': []
        }
    except Exception as e:
        return {
            'status': 'WARNING',
            'message': f'Error: {str(e)}',
            'details': []
        }

def check_sg_rules(sg):
    violations = []
    
    for rule in sg.get('IpPermissions', []):
        protocol = rule.get('IpProtocol')
        from_port = rule.get('FromPort')
        to_port = rule.get('ToPort')
        
        # Check if rule allows from 0.0.0.0/0 or ::/0
        has_public_access = False
        for ip_range in rule.get('IpRanges', []):
            if ip_range.get('CidrIp') in ['0.0.0.0/0']:
                has_public_access = True
                break
        
        for ipv6_range in rule.get('Ipv6Ranges', []):
            if ipv6_range.get('CidrIpv6') in ['::/0']:
                has_public_access = True
                break
        
        if not has_public_access:
            continue
        
        # Protocol -1 means all protocols
        if protocol == '-1':
            violations.append({
                'protocol': 'ALL',
                'port_range': 'ALL',
                'cidr': '0.0.0.0/0 or ::/0',
                'description': rule.get('IpRanges', [{}])[0].get('Description', 'No description')
            })
            continue
        
        # Check TCP/UDP protocols
        if protocol in ['tcp', 'udp']:
            # If no port specified, it means all ports
            if from_port is None or to_port is None:
                violations.append({
                    'protocol': protocol.upper(),
                    'port_range': 'ALL',
                    'cidr': '0.0.0.0/0 or ::/0',
                    'description': rule.get('IpRanges', [{}])[0].get('Description', 'No description')
                })
                continue
            
            # Check if any admin port falls in this range
            for admin_port in ADMIN_PORTS:
                if from_port <= admin_port <= to_port:
                    violations.append({
                        'protocol': protocol.upper(),
                        'port_range': f'{from_port}-{to_port}' if from_port != to_port else str(from_port),
                        'admin_port': admin_port,
                        'cidr': '0.0.0.0/0 or ::/0',
                        'description': rule.get('IpRanges', [{}])[0].get('Description', 'No description')
                    })
                    break
    
    return violations
