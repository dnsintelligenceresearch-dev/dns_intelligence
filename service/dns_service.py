import dns.resolver
import dns.reversename


# ---------------------------------------------------------
# DNS Resolver Configuration
# ---------------------------------------------------------

resolver = dns.resolver.Resolver()

# Use reliable public DNS resolvers instead of the local router DNS.
resolver.nameservers = [
    "1.1.1.1",
    "8.8.8.8"
]

resolver.timeout = 3
resolver.lifetime = 6

# ---------------------------------------------------------
# Generic DNS Record Lookup
# ---------------------------------------------------------

def lookup_record(domain, record_type):
    """
    Look up a DNS record for a domain.

    Supported record types:
    A, AAAA, MX, TXT, NS, CNAME, SOA, SRV, SPF
    """

    try:
        answers = resolver.resolve(domain, record_type)

        records = []

        for answer in answers:
            records.append(str(answer))

        return {
            "status": "success",
            "record_type": record_type,
            "records": records
        }

    except dns.resolver.NXDOMAIN:
        return {
            "status": "error",
            "record_type": record_type,
            "error": "Domain does not exist."
        }

    except dns.resolver.NoAnswer:
        return {
            "status": "success",
            "record_type": record_type,
            "records": []
        }

    except dns.resolver.Timeout:
        return {
            "status": "error",
            "record_type": record_type,
            "error": "DNS lookup timed out."
        }

    except dns.resolver.NoNameservers:
        return {
            "status": "error",
            "record_type": record_type,
            "error": "No nameservers available."
        }

    except Exception as e:
        return {
            "status": "error",
            "record_type": record_type,
            "error": str(e)
        }


# ---------------------------------------------------------
# A Record
# ---------------------------------------------------------

def lookup_a(domain):
    return lookup_record(domain, "A")


# ---------------------------------------------------------
# AAAA Record
# ---------------------------------------------------------

def lookup_aaaa(domain):
    return lookup_record(domain, "AAAA")


# ---------------------------------------------------------
# MX Record
# ---------------------------------------------------------

def lookup_mx(domain):
    try:
        answers = resolver.resolve(domain, "MX")

        records = []

        for answer in answers:
            records.append({
                "priority": answer.preference,
                "mail_server": str(answer.exchange).rstrip(".")
            })

        return {
            "status": "success",
            "record_type": "MX",
            "records": records
        }

    except dns.resolver.NXDOMAIN:
        return {
            "status": "error",
            "record_type": "MX",
            "error": "Domain does not exist."
        }

    except dns.resolver.NoAnswer:
        return {
            "status": "success",
            "record_type": "MX",
            "records": []
        }

    except dns.resolver.Timeout:
        return {
            "status": "error",
            "record_type": "MX",
            "error": "DNS lookup timed out."
        }

    except Exception as e:
        return {
            "status": "error",
            "record_type": "MX",
            "error": str(e)
        }


# ---------------------------------------------------------
# TXT Record
# ---------------------------------------------------------

def lookup_txt(domain, parent_domain_exists=False):
    """
    Look up TXT records for a domain.

    parent_domain_exists may only be set after independently confirming
    the parent name. This lets DMARC treat an absent _dmarc hostname as
    missing without changing generic TXT/SPF NXDOMAIN behavior.
    """

    try:
        answers = resolver.resolve(domain, "TXT")

        records = []

        for answer in answers:
            text = "".join(
                part.decode("utf-8", errors="replace")
                if isinstance(part, bytes)
                else str(part)
                for part in answer.strings
            )

            records.append(text)

        return {
            "status": "success",
            "record_type": "TXT",
            "records": records
        }

    except dns.resolver.NXDOMAIN:
        if parent_domain_exists:
            return {
                "status": "success",
                "record_type": "TXT",
                "records": []
            }

        return {
            "status": "error",
            "record_type": "TXT",
            "error": "Domain does not exist."
        }

    except dns.resolver.NoAnswer:
        return {
            "status": "success",
            "record_type": "TXT",
            "records": []
        }

    except dns.resolver.Timeout:
        return {
            "status": "error",
            "record_type": "TXT",
            "error": "DNS lookup timed out."
        }

    except Exception as e:
        return {
            "status": "error",
            "record_type": "TXT",
            "error": str(e)
        }


# ---------------------------------------------------------
# NS Record
# ---------------------------------------------------------

def lookup_ns(domain):
    return lookup_record(domain, "NS")


# ---------------------------------------------------------
# CNAME Record
# ---------------------------------------------------------

def lookup_cname(domain):
    return lookup_record(domain, "CNAME")


# ---------------------------------------------------------
# SOA Record
# ---------------------------------------------------------

def lookup_soa(domain):
    try:
        answer = resolver.resolve(domain, "SOA")[0]

        record = {
            "mname": str(answer.mname).rstrip("."),
            "rname": str(answer.rname).rstrip("."),
            "serial": answer.serial,
            "refresh": answer.refresh,
            "retry": answer.retry,
            "expire": answer.expire,
            "minimum": answer.minimum
        }

        return {
            "status": "success",
            "record_type": "SOA",
            "records": [record]
        }

    except dns.resolver.NXDOMAIN:
        return {
            "status": "error",
            "record_type": "SOA",
            "error": "Domain does not exist."
        }

    except dns.resolver.NoAnswer:
        return {
            "status": "success",
            "record_type": "SOA",
            "records": []
        }

    except dns.resolver.Timeout:
        return {
            "status": "error",
            "record_type": "SOA",
            "error": "DNS lookup timed out."
        }

    except Exception as e:
        return {
            "status": "error",
            "record_type": "SOA",
            "error": str(e)
        }


# ---------------------------------------------------------
# SRV Record
# ---------------------------------------------------------

def lookup_srv(domain):
    try:
        answers = resolver.resolve(domain, "SRV")

        records = []

        for answer in answers:
            records.append({
                "priority": answer.priority,
                "weight": answer.weight,
                "port": answer.port,
                "target": str(answer.target).rstrip(".")
            })

        return {
            "status": "success",
            "record_type": "SRV",
            "records": records
        }

    except dns.resolver.NXDOMAIN:
        return {
            "status": "error",
            "record_type": "SRV",
            "error": "Domain does not exist."
        }

    except dns.resolver.NoAnswer:
        return {
            "status": "success",
            "record_type": "SRV",
            "records": []
        }

    except dns.resolver.Timeout:
        return {
            "status": "error",
            "record_type": "SRV",
            "error": "DNS lookup timed out."
        }

    except Exception as e:
        return {
            "status": "error",
            "record_type": "SRV",
            "error": str(e)
        }


# ---------------------------------------------------------
# SPF Record
# ---------------------------------------------------------

def lookup_spf(domain):
    """
    SPF is normally stored inside a TXT record.

    This function returns TXT records that start with:
    v=spf1
    """

    txt_result = lookup_txt(domain)

    if txt_result["status"] != "success":
        return {
            "status": txt_result["status"],
            "record_type": "SPF",
            "records": [],
            "error": txt_result.get("error")
        }

    spf_records = [
        record
        for record in txt_result["records"]
        if record.lower().startswith("v=spf1")
    ]

    return {
        "status": "success",
        "record_type": "SPF",
        "records": spf_records
    }


# ---------------------------------------------------------
# PTR / Reverse DNS
# ---------------------------------------------------------

def lookup_ptr(ip_address):
    """
    Perform reverse DNS lookup for an IPv4 or IPv6 address.
    """

    try:
        reverse_name = dns.reversename.from_address(ip_address)

        answers = resolver.resolve(reverse_name, "PTR")

        records = [
            str(answer).rstrip(".")
            for answer in answers
        ]

        return {
            "status": "success",
            "record_type": "PTR",
            "records": records
        }

    except dns.resolver.NXDOMAIN:
        return {
            "status": "success",
            "record_type": "PTR",
            "records": []
        }

    except dns.resolver.NoAnswer:
        return {
            "status": "success",
            "record_type": "PTR",
            "records": []
        }

    except dns.resolver.Timeout:
        return {
            "status": "error",
            "record_type": "PTR",
            "error": "DNS lookup timed out."
        }

    except ValueError:
        return {
            "status": "error",
            "record_type": "PTR",
            "error": "Invalid IP address."
        }

    except Exception as e:
        return {
            "status": "error",
            "record_type": "PTR",
            "error": str(e)
        }


# ---------------------------------------------------------
# ALL DNS Records
# ---------------------------------------------------------

def lookup_all(domain):
    """
    Perform the DNS lookups that are useful for
    Email Security Auditing.
    """

    return {
        "A": lookup_a(domain),
        "AAAA": lookup_aaaa(domain),
        "MX": lookup_mx(domain),
        "TXT": lookup_txt(domain),
        "NS": lookup_ns(domain),
        "CNAME": lookup_cname(domain),
        "SOA": lookup_soa(domain),
        "SRV": lookup_srv(domain),
        "SPF": lookup_spf(domain)
    }
