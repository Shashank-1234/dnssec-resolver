
import time
import statistics
import dns.resolver
import dns.message
import dns.query
import dns.rdatatype
import matplotlib.pyplot as plt
import os
import sys

try:
    import mydig
except ImportError:
    print("Error: Could not import mydig.py.")
    sys.exit(1)

TIMEOUT = 3.5
NUM_ITERATIONS = 10 
GOOGLE_DNS = "8.8.8.8"

TEST_DOMAINS_5 = [
    "google.com", "youtube.com", "facebook.com", "instagram.com", "chatgpt.com"
]


def mydig_wr(domain):
    start_time = time.time()
    try:
        answers, i, j = mydig.resolve(domain, "A")
        if answers:
            return (time.time() - start_time) * 1000
        return None
    except Exception:
        return None

def local_resolver_resolve(domain):
    try:
        resolver = dns.resolver.Resolver()
        start_time = time.time()
        resolver.resolve(domain, 'A')
        return (time.time() - start_time) * 1000
    except:
        return None

def google_dns_resolve(domain):
    for i in range(3):
        try:
            query = dns.message.make_query(domain, dns.rdatatype.A)
            start_time = time.time()
            response = dns.query.udp(query, GOOGLE_DNS, timeout=TIMEOUT)
            if response.answer:
                return (time.time() - start_time) * 1000
            return None
        except dns.exception.Timeout:
            continue
        except:
            return None
    return None

def run_experiment(name, domains, resolve_func):
    print(f"EXPERIMENT: {name}\n")
    
    times = []
    valid_domains = []
    
    for i, domain in enumerate(domains):
        print(f"  [{i+1}/{len(domains)}] {domain}   ", end=" ", flush=True)
        
        domain_times = []
        for _ in range(NUM_ITERATIONS):
            t = resolve_func(domain)
            if t is not None:
                domain_times.append(t)
            time.sleep(0.05)
        
        if domain_times:
            avg = statistics.mean(domain_times)
            times.append(avg)
            valid_domains.append(domain)
            print(f"{avg:.1f}ms")
        else:
            print("FAILED")
            
    return {'times': times, 'domains': valid_domains}

def generate_graph(results):
    mydig_data = results['mydig']
    local_data = results['local']
    google_data = results['google']
    
    if not mydig_data['times']:
        print("Error: No data collected for mydig.")
        return

    all_domains = list(dict.fromkeys(
        mydig_data['domains'] + local_data['domains'] + google_data['domains']
    ))
    
    mydig_map = dict(zip(mydig_data['domains'], mydig_data['times']))
    local_map = dict(zip(local_data['domains'], local_data['times']))
    google_map = dict(zip(google_data['domains'], google_data['times']))
    
    mydig_times = [mydig_map.get(d, 0) for d in all_domains]
    local_times = [local_map.get(d, 0) for d in all_domains]
    google_times = [google_map.get(d, 0) for d in all_domains]
    
    fig, ax = plt.subplots(figsize=(14, 8))
    
    x = range(len(all_domains))
    width = 0.25
    
    bars1 = ax.bar([i - width for i in x], mydig_times, width, 
                   label='Exp 1: mydig (iterative)')
    bars2 = ax.bar(x, local_times, width, 
                   label='Exp 2: Local DNS')
    bars3 = ax.bar([i + width for i in x], google_times, width, 
                   label='Exp 3: Google DNS')
    
    ax.set_xlabel('Website', fontsize=12)
    ax.set_ylabel('Average Resolution Time (ms)', fontsize=12)
    ax.set_title('DNS Resolution Performance Comparison', fontsize=14)
    ax.set_xticks(x)
    ax.set_xticklabels(all_domains, rotation=0, ha='right', fontsize=10)
    ax.legend(loc='upper right')
    ax.grid(axis='y', alpha=0.3)
    
    avg_mydig = statistics.mean([t for t in mydig_times if t > 0])
    avg_local = statistics.mean([t for t in local_times if t > 0])
    avg_google = statistics.mean([t for t in google_times if t > 0])
    
    plt.tight_layout()
    plt.savefig('benchmark_results.png', dpi=150, bbox_inches='tight')
    print(f"\n[+] Graph saved to benchmark_results.png")
    
    print("\nBENCHMARK SUMMARY\n")
    print(f"Exp 1 - mydig (iterative): {avg_mydig:.1f} ms avg")
    print(f"Exp 2 - Local DNS:         {avg_local:.1f} ms avg")
    print(f"Exp 3 - Google DNS:        {avg_google:.1f} ms avg")
    print(f"\nmydig is {avg_mydig/avg_local:.1f}x slower than Local")
    print(f"mydig is {avg_mydig/avg_google:.1f}x slower than Google")

def main():
    print("Starting DNS Benchmark...")
    print(f"Testing {len(TEST_DOMAINS_5)} domains on mydig.")
    print(f"Testing {len(TEST_DOMAINS_5)} domains on Local/Google.")
    
    results = {}
    
    results['mydig'] = run_experiment("mydig", TEST_DOMAINS_5, mydig_wr)
    results['local'] = run_experiment("Local DNS", TEST_DOMAINS_5, local_resolver_resolve)
    results['google'] = run_experiment("Google DNS", TEST_DOMAINS_5, google_dns_resolve)
    
    generate_graph(results)
        


if __name__ == "__main__":
    main()