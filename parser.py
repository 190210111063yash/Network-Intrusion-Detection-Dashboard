import re

def parse_log(filepath):

    alerts = []

    with open(filepath, "r", errors="ignore") as file:
        data = file.read()

    pattern = re.compile(
        r'(\d+/\d+-\d+:\d+:\d+\.\d+).*?'
        r'\[\*\*\]\s*\[(.*?)\]\s*(.*?)\s*\[\*\*\].*?'
        r'\{(.*?)\}\s*'
        r'([\d\.]+):\d+\s*->\s*([\d\.]+):\d+',
        re.S
    )

    matches = pattern.findall(data)

    for match in matches:

        timestamp = match[0]
        sid = match[1]
        message = match[2]
        protocol = match[3]
        src_ip = match[4]
        dst_ip = match[5]

        severity = "Medium"

        threat_score=50

        # Simple severity mapping
        message_upper = message.upper()

        if "SCAN" in message_upper or "EXPLOIT" in message_upper:
            severity = "High"
            threat_score=90
        elif "ICMP" in message_upper:
            severity = "Low"
            threat_score=20

        mitre="Unknown"

        if "SCAN" in message_upper:

            mitre="T1046 Network Service Scanning"

        elif "ICMP" in message_upper:

            mitre="T1018 Remote System Discovery"

        elif "DNS" in message_upper:
            mitre="T1046"
        elif "HTTP" in message_upper:
            mitre="T1190 Exploit Public Facing Application"

        geo="Unknown"
        
        if src_ip.startswith("8."):
            geo="United States"
        elif src_ip.startswith("192.168"):
            geo="Private Network"
        elif src_ip.startswith("10."):
            geo="Private Network"


        cve="N/A"
        if "HTTP" in message_upper:
            cve="CVE-2023-44487"
        elif "SMB" in message_upper:
            cve="CVE-2017-0144"
        elif "DNS" in message_upper:
            cve="CVE-2020-1350"

        alerts.append({
            "timestamp": timestamp,
            "sid": sid,
            "message": message,
            "protocol": protocol,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "severity": severity,
            "threat_score": threat_score,
            "mitre": mitre,
            "geo": geo,
            "cve": cve
        })

    return alerts