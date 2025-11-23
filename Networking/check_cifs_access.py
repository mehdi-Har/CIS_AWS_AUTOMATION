"""
Check 6.1.2: Ensure CIFS access is restricted to trusted networks to prevent unauthorized access (Automated)
CIS AWS Foundations Benchmark

This check verifies that CIFS/SMB ports (445, 137-139) are not open to 0.0.0.0/0 in Security Groups
"""

import boto3
from botocore.exceptions import ClientError
import os
from dotenv import load_dotenv

load_dotenv()

# CIFS/SMB ports
CIFS_PORTS = [445, 137, 138, 139]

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
            
            # Check ingress rules for CIFS ports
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
                'message': 'No Security Groups allow unrestricted CIFS/SMB access from 0.0.0.0/0',
                'details': []
            }
        else:
            return {
                'status': 'FAIL',
                'message': f'Found {len(vulnerable_sgs)} Security Group(s) with unrestricted CIFS/SMB access',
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
        protocol = rule.get('IpProtocol', '')
        from_port = rule.get('FromPort')
        to_port = rule.get('ToPort')
        
        # Check all IPv4 ranges in this rule
        for ip_range in rule.get('IpRanges', []):
            cidr = ip_range.get('CidrIp', '')
            description = ip_range.get('Description', '')
            
            # Only check if CIDR is 0.0.0.0/0
            if cidr != '0.0.0.0/0':
                continue
            
            # Protocol -1 means all protocols (including TCP/UDP)
            if protocol == '-1':
                violations.append({
                    'protocol': 'ALL',
                    'port_range': 'ALL',
                    'cidr': cidr,
                    'description': description,
                    'cifs_port': 'ALL',
                    'service_name': 'All CIFS/SMB ports (445, 137-139)'
                })
                continue
            
            # Check TCP and UDP protocols
            if protocol in ['tcp', 'udp', '6', '17']:
                protocol_name = 'TCP' if protocol in ['tcp', '6'] else 'UDP'
                
                # If no port range specified, it means all ports
                if from_port is None or to_port is None:
                    violations.append({
                        'protocol': protocol_name,
                        'port_range': 'ALL',
                        'cidr': cidr,
                        'description': description,
                        'cifs_port': 'ALL',
                        'service_name': 'All CIFS/SMB ports (445, 137-139)'
                    })
                    continue
                
                # Check if any CIFS port falls in this range
                for cifs_port in CIFS_PORTS:
                    if from_port <= cifs_port <= to_port:
                        port_names = {
                            445: 'SMB (Server Message Block)',
                            137: 'NetBIOS Name Service',
                            138: 'NetBIOS Datagram Service',
                            139: 'NetBIOS Session Service'
                        }
                        
                        violations.append({
                            'protocol': protocol_name,
                            'port_range': f'{from_port}-{to_port}' if from_port != to_port else str(from_port),
                            'cidr': cidr,
                            'description': description,
                            'cifs_port': cifs_port,
                            'service_name': port_names.get(cifs_port, f'Port {cifs_port}')
                        })
                        break  # Only report once per rule
        
        # Also check IPv6 ranges
        for ip_range in rule.get('Ipv6Ranges', []):
            cidr = ip_range.get('CidrIpv6', '')
            description = ip_range.get('Description', '')
            
            # Check for unrestricted IPv6 access
            if cidr != '::/0':
                continue
            
            if protocol == '-1':
                violations.append({
                    'protocol': 'ALL',
                    'port_range': 'ALL',
                    'cidr': cidr,
                    'description': description,
                    'cifs_port': 'ALL',
                    'service_name': 'All CIFS/SMB ports (445, 137-139)'
                })
                continue
            
            if protocol in ['tcp', 'udp', '6', '17']:
                protocol_name = 'TCP' if protocol in ['tcp', '6'] else 'UDP'
                
                if from_port is None or to_port is None:
                    violations.append({
                        'protocol': protocol_name,
                        'port_range': 'ALL',
                        'cidr': cidr,
                        'description': description,
                        'cifs_port': 'ALL',
                        'service_name': 'All CIFS/SMB ports (445, 137-139)'
                    })
                    continue
                
                for cifs_port in CIFS_PORTS:
                    if from_port <= cifs_port <= to_port:
                        port_names = {
                            445: 'SMB (Server Message Block)',
                            137: 'NetBIOS Name Service',
                            138: 'NetBIOS Datagram Service',
                            139: 'NetBIOS Session Service'
                        }
                        
                        violations.append({
                            'protocol': protocol_name,
                            'port_range': f'{from_port}-{to_port}' if from_port != to_port else str(from_port),
                            'cidr': cidr,
                            'description': description,
                            'cifs_port': cifs_port,
                            'service_name': port_names.get(cifs_port, f'Port {cifs_port}')
                        })
                        break
    
    return violations
