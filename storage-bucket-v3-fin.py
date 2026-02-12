import threading
import concurrent.futures
import dns.resolver
import requests
from urllib.parse import urlparse
from queue import Queue
import tldextract
import json
import random
import os
from datetime import datetime

requests.packages.urllib3.disable_warnings()

# GrayhatWarfare API Config
API_KEY = "Greyhatwarefare-API-Key-Here"  # Replace with your actual API key
API_URL = "https://buckets.grayhatwarfare.com/api/v2/buckets"

def save_to_json(base_name, data, out_dir="results"):
    """
    Save `data` (list/dict) to a timestamped JSON file under out_dir.
    """
    try:
        os.makedirs(out_dir, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{base_name}_{timestamp}.json"
        path = os.path.join(out_dir, filename)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data if data is not None else [], fh, ensure_ascii=False, indent=2)
        print(f"[✓] Saved {len(data) if data else 0} records to {path}")
    except Exception as e:
        print(f"[!] Error saving JSON file {base_name}: {e}")


def extract_bucket_name(url):
    """Extract bucket name from URL"""
    try:
        if "s3.amazonaws.com" in url:
            return url.split("//")[1].split(".")[0]
        elif "blob.core.windows.net" in url:
            return url.split("//")[1].split(".")[0]
        elif "storage.googleapis.com" in url:
            return url.split("//")[1].split(".")[0]
        elif "digitaloceanspaces.com" in url:
            return url.split("//")[1].split(".")[0]
        return None
    except:
        return None


def verify_bucket_exists(url):
    """
    Verify if bucket actually exists and return status details
    Returns: (exists: bool, status_code: int, status: str, file_count: int)
    """
    try:
        res = requests.get(url, timeout=5, verify=False, allow_redirects=True)
        
        # 200 = Public bucket or accessible
        if res.status_code == 200:
            files_count = res.text.count("<Contents>") if "<?xml" in res.text else -1
            return (True, res.status_code, "Public/Accessible", files_count)
        
        # 403 = Forbidden/Private bucket exists but not accessible
        elif res.status_code == 403:
            if "AccessDenied" in res.text or "access denied" in res.text.lower():
                return (True, res.status_code, "Private/Forbidden", 0)
        
        # 404 = Not found
        elif res.status_code == 404:
            if "NoSuchBucket" in res.text or "not found" in res.text.lower() or "does not exist" in res.text.lower():
                return (False, res.status_code, "Not Found", -1)
        
        # Other error codes
        else:
            return (True, res.status_code, f"HTTP {res.status_code}", -1)
            
    except requests.ConnectionError:
        return (False, 0, "Connection Error", -1)
    except requests.Timeout:
        return (False, 0, "Timeout", -1)
    except Exception as e:
        return (False, 0, f"Error: {str(e)}", -1)


def count_bucket_files(url):
    """Try to count files in bucket (returns estimate or -1 if unable)"""
    try:
        res = requests.get(url, timeout=5, verify=False)
        if "<?xml" in res.text:
            return res.text.count("<Contents>")
        return -1
    except:
        return -1


def bucket_by_cname(input_file, max_threads=10):
    """
    Function 1: Check CNAME records for cloud buckets
    """
    cloud_patterns = {
        "Amazon S3": ["s3.amazonaws.com", "amazonaws.com"],
        "Google Cloud": ["storage.googleapis.com", "googleapis.com"],
        "Azure Blob": ["blob.core.windows.net"],
        "DigitalOcean": ["digitaloceanspaces.com"],
        "Backblaze": ["backblazeb2.com"],
        "Wasabi": ["wasabisys.com"],
        "IBM Cloud": ["cloud-object-storage.appdomain.cloud"]
    }

    subdomains = []
    with open(input_file, 'r') as file:
        subdomains = [line.strip() for line in file if line.strip()]

    results = []
    tasks = Queue()

    for sub in subdomains:
        tasks.put(sub)

    def worker():
        while not tasks.empty():
            subdomain = tasks.get()
            try:
                answers = dns.resolver.resolve(subdomain, 'CNAME', lifetime=5)
                for rdata in answers:
                    cname = str(rdata.target).rstrip('.')
                    matched_provider = next(
                        (provider for provider, patterns in cloud_patterns.items()
                         if any(p in cname for p in patterns)),
                        None
                    )
                    if matched_provider:
                        # Verify bucket exists
                        bucket_url = f"https://{cname}"
                        exists, status_code, status, file_count = verify_bucket_exists(bucket_url)
                        
                        results.append({
                            "domain_name": subdomain,
                            "bucket": cname,
                            "attribution_method": "CNAME",
                            "type": matched_provider,
                            "files_count": file_count,
                            "source_type": "DNS Resolution",
                            "bucket_exists": exists,
                            "bucket_status": status,
                            "http_status_code": status_code
                        })
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers):
                pass
            finally:
                tasks.task_done()

    threads = []
    for _ in range(min(max_threads, tasks.qsize())):
        t = threading.Thread(target=worker)
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    return results


def bucket_by_bruteforcing(input_file="dos.txt", max_threads=10):
    """
    Function 2: Check possible bucket URLs via HTTP requests
    """

    def normalize_domain(domain):
        try:
            if not domain.startswith("http"):
                domain = "http://" + domain
            parsed = urlparse(domain)
            host = parsed.netloc or parsed.path
            host = host.replace("www.", "").strip().lower()

            ext = tldextract.extract(host)
            if ext.domain:
                return ext.domain
            else:
                return host
        except Exception:
            return None

    def check_buckets(domain):
        results = []
        name = normalize_domain(domain)
        if not name:
            return results

        urls = {
            "AWS S3 Global": f"https://{name}.s3.amazonaws.com",
            "AWS S3 Path": f"https://s3.amazonaws.com/{name}",
            "AWS S3 us-west-1": f"https://{name}.s3-us-west-1.amazonaws.com",
            "AWS S3 us-east-1": f"https://{name}.s3-us-east-1.amazonaws.com",
            "AWS S3 ap-south-1": f"https://{name}.s3-ap-south-1.amazonaws.com",
            "AWS S3 Website us-east-1": f"http://{name}.s3-website-us-east-1.amazonaws.com",
            "AWS S3 Website us-west-1": f"http://{name}.s3-website-us-west-1.amazonaws.com",
            "AWS S3 Dualstack": f"https://{name}.s3.dualstack.us-east-1.amazonaws.com",

            "Azure Blob Global": f"https://{name}.blob.core.windows.net",
            "Azure Blob China": f"https://{name}.blob.core.chinacloudapi.cn",
            "Azure Blob US Gov": f"https://{name}.blob.core.usgovcloudapi.net",
            
            "Azure Edge": f"https://{name}.azureedge.net",

            "GCP Storage Direct": f"https://{name}.storage.googleapis.com",
            "GCP CommonData": f"http://commondatastorage.googleapis.com/{name}",

            "DO Spaces NYC3": f"https://{name}.nyc3.digitaloceanspaces.com",
            "DO Spaces SFO2": f"https://{name}.sfo2.digitaloceanspaces.com",
            "DO Spaces AMS3": f"https://{name}.ams3.digitaloceanspaces.com",
        }

        for provider, url in urls.items():
            try:
                # Verify bucket exists first
                exists, status_code, status, file_count = verify_bucket_exists(url)
                
                if exists and status_code == 200:
                    results.append({
                        "domain_name": domain,
                        "bucket": url,
                        "attribution_method": "Brute Force",
                        "type": provider,
                        "files_count": file_count,
                        "source_type": "HTTP Request",
                        "bucket_exists": exists,
                        "bucket_status": status,
                        "http_status_code": status_code
                    })
                elif exists and status_code == 403:
                    results.append({
                        "domain_name": domain,
                        "bucket": url,
                        "attribution_method": "Brute Force",
                        "type": provider,
                        "files_count": 0,
                        "source_type": "HTTP Request",
                        "bucket_exists": exists,
                        "bucket_status": status,
                        "http_status_code": status_code
                    })
            except requests.RequestException:
                pass

        return results

    with open(input_file, "r") as f:
        domains = [line.strip() for line in f if line.strip()]

    all_results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = [executor.submit(check_buckets, domain) for domain in domains]
        for future in concurrent.futures.as_completed(futures):
            all_results.extend(future.result())

    return all_results


def bucket_by_request(input_file="dos.txt", max_threads=10):
    """
    Function 3: Request subdomain and analyze response
    """
    def identify_provider(subdomain, body):
        if "amazonaws.com" in subdomain or "s3." in subdomain:
            return "Amazon S3"
        if "storage.googleapis.com" in subdomain:
            return "Google Cloud Storage"
        if "blob.core.windows.net" in subdomain:
            return "Azure Blob Storage"
        if "digitaloceanspaces.com" in subdomain:
            return "DigitalOcean Spaces"
        if "wasabisys.com" in subdomain:
            return "Wasabi"
        if "backblazeb2.com" in subdomain:
            return "Backblaze B2"
        if "accessdenied" in body:
            return "Likely S3"
        return "Unknown"

    def check(subdomain):
        if not subdomain.startswith("http"):
            subdomain = f"https://{subdomain}"
        try:
            r = requests.get(subdomain, timeout=5, verify=False)
            if r.status_code != 200:
                return None
            body = r.text.lower()
            provider = identify_provider(subdomain, body)
            files_count = r.text.count("<Contents>") if "<?xml" in r.text else -1

            # Verify bucket exists
            exists, status_code, status, _ = verify_bucket_exists(subdomain)

            if "<listbucketresult" in body:
                return {
                    "domain_name": subdomain,
                    "bucket": extract_bucket_name(subdomain) or subdomain,
                    "attribution_method": "Request Analysis",
                    "type": provider,
                    "files_count": files_count,
                    "source_type": "Public Bucket",
                    "bucket_exists": exists,
                    "bucket_status": "Public",
                    "http_status_code": status_code
                }
            elif "access denied" in body or "accessdenied" in body:
                return {
                    "domain_name": subdomain,
                    "bucket": extract_bucket_name(subdomain) or subdomain,
                    "attribution_method": "Request Analysis",
                    "type": provider,
                    "files_count": 0,
                    "source_type": "Private Bucket",
                    "bucket_exists": exists,
                    "bucket_status": "Private",
                    "http_status_code": status_code
                }
            elif "no such bucket" in body or "nosuchbucket" in body:
                return None
        except:
            return None
        return None

    with open(input_file) as f:
        subdomains = [line.strip() for line in f if line.strip()]

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as ex:
        futures = [ex.submit(check, s) for s in subdomains]
        for f in concurrent.futures.as_completed(futures):
            r = f.result()
            if r:
                results.append(r)

    return results


def fetch_buckets_from_api(keyword):
    """Fetch buckets from GrayhatWarfare API"""
    url = f"{API_URL}?keywords={keyword}"
    user_agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15"
    ]
    headers = {
        "Authorization": f"Bearer {API_KEY}",
        "Accept": "application/json",
        "User-Agent": random.choice(user_agents)
    }
    
    try:
        response = requests.get(url=url, headers=headers, timeout=5, verify=False)
        response.raise_for_status()
        return response.json()
    except Exception as e:
        print(f"[!] Error fetching from GrayhatWarfare API for keyword '{keyword}': {str(e)}")
        return None


def extract_api_bucket_info(api_response, domain_name):
    """Extract bucket information from API response and format for consistency"""
    if not isinstance(api_response, dict) or 'buckets' not in api_response:
        return []
    
    if not api_response['buckets']:
        return []
    
    results = []
    for bucket in api_response['buckets']:
        results.append({
            "domain_name": domain_name,
            "bucket": bucket.get('bucket', 'Unknown'),
            "attribution_method": "External Tool",
            "type": bucket.get('type', 'Unknown'),
            "files_count": -1,
            "source_type": "GrayhatWarfare API",
            "bucket_exists": True,
            "bucket_status": "Found via API",
            "http_status_code": 200
        })
    return results


def bucket_from_external_tool(input_file="dos.txt", max_threads=5):
    """
    Function 4: Fetch buckets from GrayhatWarfare External API
    """
    domains = []
    try:
        with open(input_file, 'r') as f:
            for line in f:
                domain = line.strip()
                if domain:
                    ext = tldextract.extract(domain)
                    if ext.domain and ext.suffix:
                        domains.append({
                            'full_domain': domain,
                            'main_domain': f"{ext.domain}.{ext.suffix}",
                            'keyword': ext.domain
                        })
    except FileNotFoundError:
        print(f"[!] File {input_file} not found")
        return []
    except Exception as e:
        print(f"[!] Error reading file: {str(e)}")
        return []

    # Get unique keywords
    unique_keywords = {}
    for domain in domains:
        keyword = domain['keyword']
        if keyword not in unique_keywords:
            unique_keywords[keyword] = []
        unique_keywords[keyword].append(domain['main_domain'])

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {}
        for keyword, domain_list in unique_keywords.items():
            future = executor.submit(fetch_buckets_from_api, keyword)
            futures[future] = (keyword, domain_list)

        for future in concurrent.futures.as_completed(futures):
            keyword, domain_list = futures[future]
            try:
                api_response = future.result()
                if api_response:
                    for domain_name in domain_list:
                        bucket_results = extract_api_bucket_info(api_response, domain_name)
                        results.extend(bucket_results)
            except Exception as e:
                print(f"[!] Error processing keyword '{keyword}': {str(e)}")

    return results


if __name__ == "__main__":
    input_file = "dos.txt"
    max_threads = 10

    print("[*] Starting parallel bucket discovery...\n")

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        f1 = executor.submit(bucket_by_cname, input_file, max_threads)
        f2 = executor.submit(bucket_by_bruteforcing, input_file, max_threads)
        f3 = executor.submit(bucket_by_request, input_file, max_threads)
        f4 = executor.submit(bucket_from_external_tool, input_file, max_threads)

        concurrent.futures.wait([f1, f2, f3, f4])

        cname_results = f1.result()
        brute_results = f2.result()
        request_results = f3.result()
        api_results = f4.result()

    # Combine all results
    all_results = cname_results + brute_results + request_results + api_results
    
    # Filter only existing buckets for summary
    existing_buckets = [r for r in all_results if r.get("bucket_exists", False)]

    # Save results as JSON files (timestamped)
    save_to_json("bucket_discovery_results", all_results)
    save_to_json("bucket_discovery_results_verified", existing_buckets)
    save_to_json("cname_results", cname_results)
    save_to_json("brute_results", brute_results)
    save_to_json("request_results", request_results)
    save_to_json("external_tool_results", api_results)

    # Print summary in formatted table
    print("\n" + "="*160)
    print(f"{'Domain Name':<30} {'Bucket':<35} {'Attribution':<18} {'Type':<20} {'Files':<8} {'Exists':<10} {'Status':<20} {'HTTP Code':<12}")
    print("="*160)
    for result in existing_buckets:
        exists_str = "✓ Yes" if result.get("bucket_exists") else "✗ No"
        print(f"{result['domain_name']:<30} {str(result['bucket']):<35} {result['attribution_method']:<18} {result['type']:<20} {str(result['files_count']):<8} {exists_str:<10} {str(result['bucket_status']):<20} {str(result['http_status_code']):<12}")
    print("="*160)
    print(f"\n[+] Total buckets found: {len(all_results)}")
    print(f"[+] Verified buckets (exist): {len(existing_buckets)}")
    print(f"    - CNAME Method: {len([r for r in existing_buckets if r['attribution_method'] == 'CNAME'])}")
    print(f"    - Brute Force: {len([r for r in existing_buckets if r['attribution_method'] == 'Brute Force'])}")
    print(f"    - Request Analysis: {len([r for r in existing_buckets if r['attribution_method'] == 'Request Analysis'])}")
    print(f"    - External Tool: {len([r for r in existing_buckets if r['attribution_method'] == 'External Tool'])}")

    # Also save as JSON
    print("\n[*] Full JSON output:\n")
    print(json.dumps(existing_buckets, indent=2))
