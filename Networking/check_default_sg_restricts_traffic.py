"""
Check 6.5: Ensure the default security group of every VPC restricts all traffic (Automated)
CIS AWS Foundations Benchmark
"""

import boto3
from botocore.exceptions import ClientError
import os
from dotenv import load_dotenv

load_dotenv()

def run():
    try:
        ec2_client = boto3.client(
            'ec2',
            aws_access_key_id=os.getenv('AWS_ACCESS_KEY_ID'),
            aws_secret_access_key=os.getenv('AWS_SECRET_ACCESS_KEY'),
            region_name=os.getenv('AWS_DEFAULT_REGION')
        )
        
        # Get all security groups that are default groups
        response = ec2_client.describe_security_groups(
            Filters=[
                {
                    'Name': 'group-name',
                    'Values': ['default']
                }
            ]
        )
        
        default_sgs = response['SecurityGroups']
        
        if not default_sgs:
            return {
                'status': 'PASS',
                'message': 'No default security groups found in this region',
                'details': []
            }
        
        violations = []
        
        for sg in default_sgs:
            has_ingress = len(sg.get('IpPermissions', [])) > 0
            has_egress = len(sg.get('IpPermissionsEgress', [])) > 0
            
            # Default SGs should have NO ingress and NO egress rules
            if has_ingress or has_egress:
                violation_details = {
                    'sg_id': sg['GroupId'],
                    'vpc_id': sg.get('VpcId', 'EC2-Classic'),
                    'ingress_rules': len(sg.get('IpPermissions', [])),
                    'egress_rules': len(sg.get('IpPermissionsEgress', [])),
                    'issues': []
                }
                
                if has_ingress:
                    violation_details['issues'].append(f"{len(sg['IpPermissions'])} ingress rule(s) present")
                    violation_details['ingress_details'] = [
                        {
                            'protocol': rule.get('IpProtocol', 'unknown'),
                            'from_port': rule.get('FromPort', 'N/A'),
                            'to_port': rule.get('ToPort', 'N/A'),
                            'ipv4_ranges': len(rule.get('IpRanges', [])),
                            'ipv6_ranges': len(rule.get('Ipv6Ranges', [])),
                            'source_groups': len(rule.get('UserIdGroupPairs', []))
                        }
                        for rule in sg['IpPermissions']
                    ]
                
                if has_egress:
                    violation_details['issues'].append(f"{len(sg['IpPermissionsEgress'])} egress rule(s) present")
                    violation_details['egress_details'] = [
                        {
                            'protocol': rule.get('IpProtocol', 'unknown'),
                            'from_port': rule.get('FromPort', 'N/A'),
                            'to_port': rule.get('ToPort', 'N/A'),
                            'ipv4_ranges': len(rule.get('IpRanges', [])),
                            'ipv6_ranges': len(rule.get('Ipv6Ranges', [])),
                            'destination_groups': len(rule.get('UserIdGroupPairs', []))
                        }
                        for rule in sg['IpPermissionsEgress']
                    ]
                
                violations.append(violation_details)
        
        # Build result
        if violations:
            return {
                'status': 'FAIL',
                'message': f'Found {len(violations)} default security group(s) that do not restrict all traffic',
                'details': violations
            }
        else:
            return {
                'status': 'PASS',
                'message': f'All {len(default_sgs)} default security group(s) properly restrict all traffic (no ingress/egress rules)',
                'details': []
            }
            
    except ClientError as e:
        error_code = e.response['Error']['Code']
        if error_code in ['UnauthorizedOperation', 'AccessDenied']:
            return {
                'status': 'WARNING',
                'message': 'Insufficient permissions to check default security groups',
                'details': []
            }
        else:
            return {
                'status': 'WARNING',
                'message': f'Error checking default security groups: {e.response["Error"]["Message"]}',
                'details': []
            }
    except Exception as e:
        return {
            'status': 'WARNING',
            'message': f'Error: {str(e)}',
            'details': []
        }