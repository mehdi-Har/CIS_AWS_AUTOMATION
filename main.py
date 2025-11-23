import boto3
from botocore.exceptions import ClientError
import os
from dotenv import load_dotenv

# Import S3 checks
from checks import check_s3_policy, check_mfa_delete, check_block_public_access

# Import Networking checks (including EBS, CIFS, IPv6 admin ports, default SG)
from Networking import (
    check_nacl_ingress, 
    check_sg_ingress, 
    check_ebs_encryption, 
    check_cifs_access,
    check_sg_ipv6_admin_ports,
    check_default_sg_restricts_traffic
)

load_dotenv()

def print_s3_check_result(check_id, check_name, result):
    """Print S3 check result"""
    status_icon = "PASS" if result['status'] == "PASS" else "FAIL" if result['status'] == "FAIL" else "WARN"
    
    print(f"  [{check_id}] {check_name}")
    print(f"  Status: {status_icon}")
    print(f"  {result['message']}")
    
    # Print per-bucket details if available
    if 'buckets' in result and result['buckets']:
        print(f"\n  Per-Bucket Results:")
        for bucket_name, bucket_result in result['buckets'].items():
            bucket_status = bucket_result['status']
            bucket_icon = "PASS" if bucket_status == "PASS" else "FAIL" if bucket_status == "FAIL" else "WARN"
            print(f"    - {bucket_name}: {bucket_icon} - {bucket_result['message']}")
    print()

def print_network_check_result(check_id, check_name, result):
    """Print network check result with detailed violations"""
    status_icon = "PASS" if result['status'] == "PASS" else "FAIL" if result['status'] == "FAIL" else "WARN"
    
    print(f"  [{check_id}] {check_name}")
    print(f"  Status: {status_icon}")
    print(f"  {result['message']}")
    
    # Print detailed violations if any
    if result.get('details'):
        print(f"\n  Detailed Findings:")
        
        for item in result['details']:
            if 'nacl_id' in item:  # NACL violation
                print(f"\n  Network ACL: {item['nacl_id']} (VPC: {item['vpc_id']})")
                for violation in item['violations']:
                    print(f"    - Rule #{violation['rule_number']}: {violation['protocol']} "
                          f"Port {violation.get('port_range', 'ALL')} from {violation['cidr']}")
                    if 'admin_port' in violation:
                        print(f"      Exposes admin port: {violation['admin_port']}")
            
            elif 'sg_id' in item:  # Security Group violation
                print(f"\n  Security Group: {item['sg_name']} ({item['sg_id']})")
                print(f"  VPC: {item['vpc_id']}")
                for violation in item['violations']:
                    print(f"    - {violation['protocol']} Port {violation.get('port_range', 'ALL')} "
                          f"from {violation['cidr']}")
                    if 'admin_port' in violation:
                        port_names = {22: 'SSH', 3389: 'RDP', 5985: 'WinRM-HTTP', 5986: 'WinRM-HTTPS'}
                        port_name = port_names.get(violation['admin_port'], f"Port {violation['admin_port']}")
                        print(f"      Exposes: {port_name} (Port {violation['admin_port']})")
                    if 'cifs_port' in violation:
                        print(f"      Exposes CIFS: {violation.get('service_name', f'Port {violation['cifs_port']}')}")
                    if violation.get('description'):
                        print(f"      Description: {violation['description']}")
    
    print()

def print_ebs_check_result(check_id, check_name, result):
    """Print EBS encryption check result"""
    status_icon = "PASS" if result['status'] == "PASS" else "FAIL" if result['status'] == "FAIL" else "WARN"
    
    print(f"  [{check_id}] {check_name}")
    print(f"  Status: {status_icon}")
    print(f"  {result['message']}")
    
    if result.get('details'):
        print(f"\n  Regional Status:")
        for detail in result['details']:
            if detail['type'] == 'non_compliant':
                print(f"\n  Non-Compliant Regions ({detail['count']}):")
                for region in detail['regions']:
                    print(f"    - {region}")
            elif detail['type'] == 'compliant':
                print(f"\n  Compliant Regions ({detail['count']}):")
                # Only show first 5 regions to avoid clutter
                regions_to_show = detail['regions'][:5]
                for region in regions_to_show:
                    print(f"    - {region}")
                if len(detail['regions']) > 5:
                    print(f"    ... and {len(detail['regions']) - 5} more")
            elif detail['type'] == 'errors':
                print(f"\n  Errors ({detail['count']}):")
                for error in detail['regions']:
                    print(f"    - {error['region']}: {error['error']}")
    
    print()

def print_ipv6_sg_check_result(check_id, check_name, result):
    """Print IPv6 security group check result"""
    status_icon = "PASS" if result['status'] == "PASS" else "FAIL" if result['status'] == "FAIL" else "WARN"
    
    print(f"  [{check_id}] {check_name}")
    print(f"  Status: {status_icon}")
    print(f"  {result['message']}")
    
    if result.get('details'):
        print(f"\n  Detailed Findings:")
        for item in result['details']:
            print(f"\n  Security Group: {item['sg_name']} ({item['sg_id']})")
            print(f"  VPC: {item['vpc_id']}")
            print(f"  Description: {item['description']}")
            print(f"  Violations:")
            for violation in item['violations']:
                print(f"    - {violation['port_name']} (Port {violation['port']}) exposed from ::/0")
                print(f"      Protocol: {violation['protocol']}")
                print(f"      Port Range: {violation['from_port']} - {violation['to_port']}")
                if violation.get('description') and violation['description'] != 'No description':
                    print(f"      Rule Description: {violation['description']}")
    
    print()

def print_default_sg_check_result(check_id, check_name, result):
    """Print default security group check result"""
    status_icon = "PASS" if result['status'] == "PASS" else "FAIL" if result['status'] == "FAIL" else "WARN"
    
    print(f"  [{check_id}] {check_name}")
    print(f"  Status: {status_icon}")
    print(f"  {result['message']}")
    
    if result.get('details'):
        print(f"\n  Detailed Findings:")
        for item in result['details']:
            print(f"\n  Default Security Group: {item['sg_id']}")
            print(f"  VPC: {item['vpc_id']}")
            print(f"  Issues: {', '.join(item['issues'])}")
            
            if 'ingress_details' in item:
                print(f"\n  Ingress Rules ({item['ingress_rules']}):")
                for rule in item['ingress_details']:
                    print(f"    - Protocol: {rule['protocol']}, Ports: {rule['from_port']}-{rule['to_port']}")
                    print(f"      IPv4 Ranges: {rule['ipv4_ranges']}, IPv6 Ranges: {rule['ipv6_ranges']}, Source SGs: {rule['source_groups']}")
            
            if 'egress_details' in item:
                print(f"\n  Egress Rules ({item['egress_rules']}):")
                for rule in item['egress_details']:
                    print(f"    - Protocol: {rule['protocol']}, Ports: {rule['from_port']}-{rule['to_port']}")
                    print(f"      IPv4 Ranges: {rule['ipv4_ranges']}, IPv6 Ranges: {rule['ipv6_ranges']}, Dest SGs: {rule['destination_groups']}")
    
    print()

def run_s3_checks():
    """Run all S3 security checks"""
    print("\n" + "="*80)
    print("SECTION 3: S3 STORAGE SECURITY")
    print("="*80)
    
    print("\nRunning S3 checks...\n")
    print("-" * 80)
    
    results = {}
    
    # Run each S3 check (each check handles bucket iteration internally)
    results['http_policy'] = check_s3_policy.run()
    print_s3_check_result("3.1.1", "Deny HTTP Requests", results['http_policy'])
    
    results['mfa_delete'] = check_mfa_delete.run()
    print_s3_check_result("3.1.2", "MFA Delete Enabled", results['mfa_delete'])
    
    results['block_public'] = check_block_public_access.run()
    print_s3_check_result("3.1.4", "Block Public Access", results['block_public'])
    
    return results

def run_networking_checks():
    """Run all networking security checks"""
    print("\n" + "="*80)
    print("SECTION 6: NETWORKING SECURITY")
    print("="*80)
    
    region = os.getenv('AWS_DEFAULT_REGION')
    print(f"\nChecking region: {region}\n")
    
    results = {}
    
    print("-" * 80)
    print("\nRunning Network Checks...\n")
    
    # Check 6.1.1 - EBS Encryption
    print("Checking EBS encryption across all regions...")
    results['ebs_encryption'] = check_ebs_encryption.run()
    print_ebs_check_result("6.1.1", "EBS Volume Encryption Enabled in All Regions", results['ebs_encryption'])
    
    # Check 6.1.2 - CIFS Access
    print("Checking CIFS/SMB access restrictions...")
    results['cifs'] = check_cifs_access.run()
    print_network_check_result("6.1.2", "CIFS Access Restricted to Trusted Networks", results['cifs'])
    
    # Check 6.2 - Network ACLs
    print("Checking Network ACLs...")
    results['nacl'] = check_nacl_ingress.run()
    print_network_check_result("6.2", "Network ACLs - No unrestricted admin port access", results['nacl'])
    
    # Check 6.3 - Security Groups (IPv4)
    print("Checking Security Groups (IPv4)...")
    results['sg'] = check_sg_ingress.run()
    print_network_check_result("6.3", "Security Groups - No unrestricted admin port access", results['sg'])
    
    # Check 6.4 - Security Groups (IPv6)
    print("Checking Security Groups for IPv6 admin port access...")
    results['sg_ipv6'] = check_sg_ipv6_admin_ports.run()
    print_ipv6_sg_check_result("6.4", "No Security Groups Allow Ingress from ::/0 to Admin Ports", results['sg_ipv6'])
    
    # Check 6.5 - Default Security Groups
    print("Checking default security groups...")
    results['default_sg'] = check_default_sg_restricts_traffic.run()
    print_default_sg_check_result("6.5", "Default Security Groups Restrict All Traffic", results['default_sg'])
    
    return results

def print_overall_summary(s3_results, network_results):
    """Print overall summary of all checks"""
    print("\n" + "="*80)
    print("OVERALL SUMMARY")
    print("="*80)
    
    # S3 Summary
    s3_total = len(s3_results)
    s3_passed = sum(1 for result in s3_results.values() if result['status'] == 'PASS')
    s3_failed = sum(1 for result in s3_results.values() if result['status'] == 'FAIL')
    s3_manual = sum(1 for result in s3_results.values() if result['status'] == 'MANUAL')
    s3_warnings = sum(1 for result in s3_results.values() if result['status'] == 'WARNING')
    
    # Network Summary (includes EBS, CIFS, NACL, SG, IPv6 SG, Default SG)
    net_total = len(network_results)
    net_passed = sum(1 for result in network_results.values() if result['status'] == 'PASS')
    net_failed = sum(1 for result in network_results.values() if result['status'] == 'FAIL')
    net_warnings = sum(1 for result in network_results.values() if result['status'] == 'WARNING')
    
    print("\nS3 Storage Security:")
    print(f"  Total Checks: {s3_total}")
    print(f"  Passed: {s3_passed}")
    print(f"  Failed: {s3_failed}")
    print(f"  Manual Review: {s3_manual}")
    print(f"  Warnings: {s3_warnings}")
    if s3_total > 0:
        print(f"  Compliance Score: {(s3_passed/s3_total)*100:.1f}%")
    
    print("\nNetworking Security (includes EBS, CIFS, IPv6 & Default SG):")
    print(f"  Total Checks: {net_total}")
    print(f"  Passed: {net_passed}")
    print(f"  Failed: {net_failed}")
    print(f"  Warnings: {net_warnings}")
    if net_total > 0:
        print(f"  Compliance Score: {(net_passed/net_total)*100:.1f}%")
    
    # Overall
    total_all = s3_total + net_total
    passed_all = s3_passed + net_passed
    
    print("\n" + "-"*80)
    print("OVERALL COMPLIANCE:")
    print(f"  Total Checks: {total_all}")
    print(f"  Passed: {passed_all}")
    print(f"  Failed: {s3_failed + net_failed}")
    if total_all > 0:
        print(f"  Overall Score: {(passed_all/total_all)*100:.1f}%")
    
    print("\n" + "="*80)

def main():
    print("="*80)
    print("AWS SECURITY COMPLIANCE CHECKER")
    print("CIS AWS Foundations Benchmark")
    print("="*80)
    
    # Verify credentials are set
    if not all([os.getenv('AWS_ACCESS_KEY_ID'), 
                os.getenv('AWS_SECRET_ACCESS_KEY'), 
                os.getenv('AWS_DEFAULT_REGION')]):
        print("\nError: AWS credentials not found in .env file")
        print("Please create a .env file with:")
        print("  AWS_ACCESS_KEY_ID=your_key")
        print("  AWS_SECRET_ACCESS_KEY=your_secret")
        print("  AWS_DEFAULT_REGION=your_region")
        return
    
    # Run all checks
    s3_results = run_s3_checks()
    network_results = run_networking_checks()
    
    # Print overall summary
    print_overall_summary(s3_results, network_results)

if __name__ == "__main__":
    main()