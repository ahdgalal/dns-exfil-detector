from scapy.all import sniff, DNS, DNSQR
import math
import json
import argparse

def entropy(query):
    sub_domain=query.rstrip('.').split('.')[:-2]
    if sub_domain==[]: return [None, 0]
    ent,n=0,0
    dict_subdomain={}
    for s in sub_domain:    
        n+=len(s)
        for ch in s:
            dict_subdomain[ch]=dict_subdomain.get(ch,0)+1
    e=0
    for ch in dict_subdomain:
            p=dict_subdomain[ch]/n
            e += p * math.log2(p)
    ent -= e
    return [ent,n]

def process(packets, output):
    if not packets.haslayer(DNS) or not packets.haslayer(DNSQR):
        return
    
    #DNS Query because that's where exfiltiration happen
    if packets[DNS].qr==0:
        packet = packets[DNSQR].qname.decode(errors="replace")
        ent=entropy(packet)
        report(packet,ent, output)

def report(p,e, output):
    data = {
            "query": p,
            "entropy": e[0],
            "length": e[1],
            "suspicious": e[1] > 30
        }
    try:
        with open(output, "a") as f:
            json.dump(data, f)
            f.write("\n")
    except OSError as err:
         print(f"Message: {err}")

def main():
    parser = argparse.ArgumentParser(description="DNS Query Logger")
    parser.add_argument(
        "--count",
        type=int,
        default=5,
        help="Number of packets to capture"
    )
    parser.add_argument(
        "--output",
        default="DNS_Queries_report.jsonl",
        help="Output JSON file name"
    )
    args = parser.parse_args()
    sniff(
          prn=lambda pkt: process(pkt, args.output), 
          filter="udp port 53",
          count=args.count
          )

if __name__ == "__main__":
    main()