"""
Check 3.1.4: Ensure S3 bucket Block Public Access is enabled
CIS AWS Foundations Benchmark
"""

import boto3
from botocore.exceptions import ClientError
import os
from dotenv import load_dotenv

load_dotenv()

def run():
    s3_client = boto3.client(
        's3',
        aws_access_key_id=os.getenv('AWS_ACCESS_KEY_ID'),
        aws_secret_access_key=os.getenv('AWS_SECRET_ACCESS_KEY'),
        region_name=os.getenv('AWS_DEFAULT_REGION')
    )
    
    results = {}
    
    try:
        # Get all buckets
        response = s3_client.list_buckets()
        buckets = [bucket['Name'] for bucket in response['Buckets']]
        
        if not buckets:
            return {
                'status': 'WARNING',
                'message': 'No S3 buckets found',
                'buckets': {}
            }
        
        # Check each bucket
        for bucket_name in buckets:
            results[bucket_name] = check_bucket_public_access(s3_client, bucket_name)
        
        # Calculate overall status
        passed = sum(1 for r in results.values() if r['status'] == 'PASS')
        failed = sum(1 for r in results.values() if r['status'] == 'FAIL')
        warnings = sum(1 for r in results.values() if r['status'] == 'WARNING')
        
        if passed == len(buckets):
            overall_status = 'PASS'
            overall_message = f'All {len(buckets)} bucket(s) have Block Public Access enabled'
        elif warnings > 0 and failed == 0:
            overall_status = 'WARNING'
            overall_message = f'{warnings}/{len(buckets)} bucket(s) could not be checked'
        else:
            overall_status = 'FAIL'
            overall_message = f'{failed}/{len(buckets)} bucket(s) do not have all Block Public Access settings enabled'
        
        return {
            'status': overall_status,
            'message': overall_message,
            'buckets': results
        }
        
    except ClientError as e:
        return {
            'status': 'WARNING',
            'message': f'Unable to list buckets: {e.response["Error"]["Message"]}',
            'buckets': {}
        }
    except Exception as e:
        return {
            'status': 'WARNING',
            'message': f'Error: {str(e)}',
            'buckets': {}
        }


def check_bucket_public_access(s3_client, bucket_name):
    """Check individual bucket Block Public Access configuration"""
    try:
        # Get Public Access Block configuration
        response = s3_client.get_public_access_block(Bucket=bucket_name)
        config = response['PublicAccessBlockConfiguration']
        
        # Check all four settings
        block_public_acls = config.get('BlockPublicAcls', False)
        ignore_public_acls = config.get('IgnorePublicAcls', False)
        block_public_policy = config.get('BlockPublicPolicy', False)
        restrict_public_buckets = config.get('RestrictPublicBuckets', False)
        
        # All must be True for compliance
        if all([block_public_acls, ignore_public_acls, 
                block_public_policy, restrict_public_buckets]):
            return {
                'status': 'PASS',
                'message': 'All Block Public Access settings enabled'
            }
        else:
            disabled = get_disabled_settings(config)
            return {
                'status': 'FAIL',
                'message': f'Not fully enabled. Disabled: {", ".join(disabled)}'
            }
            
    except ClientError as e:
        if e.response['Error']['Code'] == 'NoSuchPublicAccessBlockConfiguration':
            return {
                'status': 'FAIL',
                'message': 'Block Public Access not configured (all settings disabled)'
            }
        else:
            return {
                'status': 'WARNING',
                'message': f'Unable to check: {e.response["Error"]["Message"]}'
            }
    except Exception as e:
        return {
            'status': 'WARNING',
            'message': f'Error: {str(e)}'
        }


def get_disabled_settings(config):
    """Get list of disabled Block Public Access settings"""
    disabled = []
    
    if not config.get('BlockPublicAcls', False):
        disabled.append('BlockPublicAcls')
    if not config.get('IgnorePublicAcls', False):
        disabled.append('IgnorePublicAcls')
    if not config.get('BlockPublicPolicy', False):
        disabled.append('BlockPublicPolicy')
    if not config.get('RestrictPublicBuckets', False):
        disabled.append('RestrictPublicBuckets')
    
    return disabled


