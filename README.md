# DNSSEC Resolver

A Python implementation of a DNSSEC-validating DNS resolver that performs full chain-of-trust verification from the root zone to the target domain.

## Overview

This resolver implements iterative DNS resolution with complete DNSSEC validation, including:

- **Root trust anchor verification** using IANA's published DS records
- **Chain-of-trust validation** through the DNS hierarchy (Root → TLD → Authoritative)
- **DNSKEY/DS record verification** at each delegation point
- **RRSIG signature validation** for all signed records
- **NSEC/NSEC3 denial-of-existence** verification for NXDOMAIN responses
- **CNAME chain following** with validation at each step

## Installation

```bash
pip install -r requirements.txt
```

## Usage

### DNSSEC Resolver

```bash
python dnssec.py <domain>
```

**Examples:**
```bash
python dnssec.py verisigninc.com    # DNSSEC-signed domain → SUCCESS
python dnssec.py dnssec-failed.org  # Intentionally broken → FAILED
python dnssec.py google.com         # Unsigned domain → NOT SUPPORTED
```

### DNS Resolver (without DNSSEC)

```bash
python mydig.py <domain> <record_type>
```

**Examples:**
```bash
python mydig.py www.cnn.com A
python mydig.py google.com NS
python mydig.py gmail.com MX
```

## Benchmarking

The benchmark compares resolution times across three methods:

| Resolver | Avg Resolution Time | Notes |
|----------|---------------------|-------|
| **mydig (iterative)** | ~180-250 ms | Full iterative resolution from root |
| **Local DNS** | ~15-30 ms | Cached recursive resolver |
| **Google DNS (8.8.8.8)** | ~20-40 ms | Single hop to Google's resolver |

Run the benchmark:
```bash
python benchmark.py
```

### Results

![Benchmark Results](benchmark_results.png)

**Key observations:**
- Iterative resolution is ~6-10x slower than cached resolvers due to multiple round trips
- Local DNS benefits from caching; subsequent queries are near-instant
- Google DNS provides consistent low-latency responses globally

