"""
Check 6.1.1: Ensure EBS volume encryption is enabled in all regions (Automated)
CIS AWS Foundations Benchmark
"""

import boto3
from botocore.exceptions import ClientError
import os
from dotenv import load_dotenv

load_dotenv()

def run():
    # Get list of all AWS regions
    ec2_client = boto3.client(
        'ec2',
        aws_access_key_id=os.getenv('AWS_ACCESS_KEY_ID'),
        aws_secret_access_key=os.getenv('AWS_SECRET_ACCESS_KEY'),
        region_name=os.getenv('AWS_DEFAULT_REGION')
    )
    
    try:
        # Get all regions
        regions_response = ec2_client.describe_regions()
        regions = [region['RegionName'] for region in regions_response['Regions']]
        non_compliant_regions = []
        compliant_regions = []
        error_regions = []
        
        for region in regions:
            try:
                # Create EC2 client for each region
                regional_client = boto3.client(
                    'ec2',
                    aws_access_key_id=os.getenv('AWS_ACCESS_KEY_ID'),
                    aws_secret_access_key=os.getenv('AWS_SECRET_ACCESS_KEY'),
                    region_name=region
                )
                
                # Check EBS encryption by default status
                response = regional_client.get_ebs_encryption_by_default()
                
                if response['EbsEncryptionByDefault']:
                    compliant_regions.append(region)
                else:
                    non_compliant_regions.append(region)
                    
            except ClientError as e:
                error_code = e.response['Error']['Code']
                if error_code in ['UnauthorizedOperation', 'AccessDenied']:
                    error_regions.append({
                        'region': region,
                        'error': 'Insufficient permissions'
                    })
                else:
                    error_regions.append({
                        'region': region,
                        'error': e.response['Error']['Message']
                    })
            except Exception as e:
                error_regions.append({
                    'region': region,
                    'error': str(e)
                })
        
        # Build result
        details = []
        
        if non_compliant_regions:
            details.append({
                'type': 'non_compliant',
                'regions': non_compliant_regions,
                'count': len(non_compliant_regions)
            })
        
        if compliant_regions:
            details.append({
                'type': 'compliant',
                'regions': compliant_regions,
                'count': len(compliant_regions)
            })
        
        if error_regions:
            details.append({
                'type': 'errors',
                'regions': error_regions,
                'count': len(error_regions)
            })
        
        # Determine overall status
        if non_compliant_regions:
            return {
                'status': 'FAIL',
                'message': f'EBS encryption by default is NOT enabled in {len(non_compliant_regions)} region(s): {", ".join(non_compliant_regions)}',
                'details': details
            }
        elif error_regions and not compliant_regions:
            return {
                'status': 'WARNING',
                'message': f'Unable to check {len(error_regions)} region(s) due to errors',
                'details': details
            }
        else:
            return {
                'status': 'PASS',
                'message': f'EBS encryption by default is enabled in all {len(compliant_regions)} accessible region(s)',
                'details': details
            }
            
    except ClientError as e:
        return {
            'status': 'WARNING',
            'message': f'Unable to retrieve regions: {e.response["Error"]["Message"]}',
            'details': []
        }
    except Exception as e:
        return {
            'status': 'WARNING',
            'message': f'Error: {str(e)}',
            'details': []
        }
