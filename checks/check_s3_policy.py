"""
Check 3.1.1: Ensure S3 bucket policy denies HTTP requests
CIS AWS Foundations Benchmark
"""

import boto3
import json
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
            results[bucket_name] = check_bucket_policy(s3_client, bucket_name)
        
        # Calculate overall status
        all_passed = all(r['status'] == 'PASS' for r in results.values())
        all_failed = all(r['status'] == 'FAIL' for r in results.values())
        
        if all_passed:
            overall_status = 'PASS'
            overall_message = f'All {len(buckets)} bucket(s) deny HTTP requests'
        elif all_failed:
            overall_status = 'FAIL'
            overall_message = f'All {len(buckets)} bucket(s) allow HTTP requests'
        else:
            passed = sum(1 for r in results.values() if r['status'] == 'PASS')
            failed = sum(1 for r in results.values() if r['status'] == 'FAIL')
            overall_status = 'FAIL'
            overall_message = f'{passed}/{len(buckets)} bucket(s) deny HTTP, {failed} allow HTTP'
        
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


def check_bucket_policy(s3_client, bucket_name):
    """Check individual bucket policy"""
    try:
        # Get bucket policy
        response = s3_client.get_bucket_policy(Bucket=bucket_name)
        policy = json.loads(response['Policy'])
        
        # Check if policy denies non-secure transport
        if has_deny_http_statement(policy):
            return {
                'status': 'PASS',
                'message': 'Bucket policy denies HTTP requests (HTTPS enforced)'
            }
        else:
            return {
                'status': 'FAIL',
                'message': 'Bucket policy does not explicitly deny HTTP requests'
            }
            
    except ClientError as e:
        if e.response['Error']['Code'] == 'NoSuchBucketPolicy':
            return {
                'status': 'FAIL',
                'message': 'No bucket policy found - HTTP requests are not denied'
            }
        else:
            return {
                'status': 'WARNING',
                'message': f'Unable to check policy: {str(e)}'
            }
    except Exception as e:
        return {
            'status': 'WARNING',
            'message': f'Error checking policy: {str(e)}'
        }


def has_deny_http_statement(policy):
    """Check if policy has a statement that denies HTTP requests"""
    if 'Statement' not in policy:
        return False
    
    for statement in policy['Statement']:
        # Must be a Deny effect
        if statement.get('Effect') != 'Deny':
            continue
        
        # Must have a Condition
        if 'Condition' not in statement:
            continue
        
        condition = statement['Condition']
        
        # Check for Bool condition with aws:SecureTransport = false
        if 'Bool' in condition:
            secure_transport = condition['Bool'].get('aws:SecureTransport')
            if secure_transport == 'false' or secure_transport == False:
                return True
    
    return False
