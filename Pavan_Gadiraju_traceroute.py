#This program traces a traceroute dump and prints out the summary of the trace.
# CSCI 4760 (59929)
# Pavan Gadiraju, November 17th 2025

import re 
import sys

def main(dump_filename):
    # Dictionaries to store state
    sent_packets = {} 
    results = {}
    #State variables for ICMP parsing
    current_icmp_time = None
    current_router_ip = None

    with open(dump_filename, 'r', encoding='utf-8-sig', errors='ignore') as infile:
        for line in infile:
            line = line.strip()
            if not line: continue
            
            # Clean dirty input so lines start with timestamps
            if line.startswith('['):
                line = re.sub(r'\[.*?\]\s*', '', line)
            
            if 'proto TCP' in line and line[0].isdigit():
                tokens = line.split(' ')
                tstamp = float(tokens[0])
                ttl=''
                id = ''
                for i in range(len(tokens)):
                    if tokens[i] == 'ttl':
                        ttl = tokens[i + 1].replace(',', '') 
                    if tokens[i] == 'id':
                        id = tokens[i + 1].replace(',', '')  
                
                # we store this sent packet for matching later on
                if id and ttl:
                    sent_packets[id] = {'t': tstamp, 'ttl': int(ttl)}
                
                
            elif 'proto ICMP' in line:
                tokens = line.split(' ')
                #safety check
                if tokens[0].replace('.', '').isdigit():
                    current_icmp_time = float(tokens[0])
            
            # catching router IP
            elif 'ICMP time exceeded' in line:
                parts = line.split('>')
                if len(parts) > 0:
                    current_router_ip = parts[0].strip().split(' ')[-1]

            elif 'id' in line and current_icmp_time and current_router_ip:
                clean_line = line.replace(',', '').replace('(', '').replace(')', '')
                tokens = clean_line.split(' ')
                original_id = ''
                
                for i in range(len(tokens)):
                    if tokens[i] == 'id':
                        original_id = tokens[i+1]
                        break
                
                if original_id in sent_packets:
                    data = sent_packets[original_id]
                    rtt = (current_icmp_time - data['t']) * 1000
                    ttl_key = data['ttl']
                    
                    if ttl_key not in results:
                        results[ttl_key] = {'ip': current_router_ip, 'rtts': []}
                    
                    results[ttl_key]['rtts'].append(rtt)
                    
                    current_icmp_time = None
                    current_router_ip = None

#sorting keys
    with open('output.txt', 'w') as outfile:        
        sorted_ttls = sorted(results.keys())
        for ttl in sorted_ttls:
            data = results[ttl]
            header = f"TTL {ttl}"
            ip_line = f"{data['ip']}"
            
            print(header)
            outfile.write(header + '\n')
            
            print(ip_line)
            outfile.write(ip_line + '\n')
            
            for rtt in data['rtts']:
                rtt_str = f"{rtt:.3f} ms"
                print(rtt_str)
                outfile.write(rtt_str + '\n')


import sys
if __name__ == '__main__':
    if len(sys.argv) >= 2:
        filename = sys.argv[1]
    else:
        filename = 'sampletcpdump.txt'

    main(filename)