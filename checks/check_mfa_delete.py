"""
Check 3.1.2: Ensure MFA Delete is enabled on S3 buckets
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
            results[bucket_name] = check_bucket_mfa_delete(s3_client, bucket_name)
        
        # Calculate overall status
        passed = sum(1 for r in results.values() if r['status'] == 'PASS')
        failed = sum(1 for r in results.values() if r['status'] == 'FAIL')
        manual = sum(1 for r in results.values() if r['status'] == 'MANUAL')
        
        if passed == len(buckets):
            overall_status = 'PASS'
            overall_message = f'All {len(buckets)} bucket(s) have MFA Delete enabled'
        elif manual > 0:
            overall_status = 'MANUAL'
            overall_message = f'{manual}/{len(buckets)} bucket(s) require manual review'
        else:
            overall_status = 'FAIL'
            overall_message = f'{failed}/{len(buckets)} bucket(s) do not have MFA Delete enabled'
        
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


def check_bucket_mfa_delete(s3_client, bucket_name):
    """Check individual bucket MFA Delete configuration"""
    try:
        # Get bucket versioning configuration
        response = s3_client.get_bucket_versioning(Bucket=bucket_name)
        
        versioning_status = response.get('Status', 'Disabled')
        mfa_delete = response.get('MFADelete', 'Disabled')
        
        # Check versioning first (required for MFA Delete)
        if versioning_status != 'Enabled':
            return {
                'status': 'FAIL',
                'message': 'Versioning not enabled (required for MFA Delete)'
            }
        
        # Check MFA Delete status
        if mfa_delete == 'Enabled':
            return {
                'status': 'PASS',
                'message': 'MFA Delete is enabled'
            }
        else:
            return {
                'status': 'MANUAL',
                'message': 'MFA Delete not enabled - requires root account to verify'
            }
            
    except ClientError as e:
        return {
            'status': 'MANUAL',
            'message': f'Unable to check: {e.response["Error"]["Message"]}'
        }
    except Exception as e:
        return {
            'status': 'MANUAL',
            'message': f'Error: {str(e)}'
        }

