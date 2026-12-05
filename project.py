import re
import sys
from tabulate import tabulate

PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?P<ip>\S+)\s+"
    r"(?P<status>SUCCESS|FAILED)\s+"
    r"user=(?P<username>\S+)\s+"
    r"path=(?P<path>.+?)\s*$"
)

DEFAULT_BLACKLIST = [
    "/.env",
    "/wp-admin",
    "/etc/passwd",
    "select * from",
]


def main():
    if len(sys.argv) != 2 :
        sys.exit("Error need to write Usage like this python project.py filename(logname)")

    log_name = sys.argv[1]
    
    try:
        with open(log_name, encoding="utf-8", errors="replace") as f :
            line = f.readlines()
    except FileNotFoundError:
        sys.exit(f"Error: file not found: {log_name}")
    total_line = len(line)
    save = parse_log_lines(line)
    if not save:
        sys.exit("No valid log lines found.")

    brute_force = detect_bruteforce(save)
    hits = detect_suspicious_paths(save)
    level = evaluate_threat_level(brute_force,hits)

    print(render_report(log_name,total_line,save,brute_force,hits,level))
    
def parse_log_lines(lines:list[str])-> list[dict]:
    save = []
    for l in lines:
        match = PATTERN.match(l.strip())
        if match :
            save.append(match.groupdict())
    return save

def detect_bruteforce(save, threshold=5):
    count = {}
    for i in save:
        if i["status"] == "FAILED":
            if i["ip"] not in count :
                count[i["ip"]] = 1
            else:
                count[i["ip"]] +=1
    result = {}
    for strs , counts in count.items():
        if counts >= threshold:
            result[strs] = counts
    return result

def detect_suspicious_paths(save, blacklist=None):

    if blacklist is None:
        blacklist = DEFAULT_BLACKLIST

    lower_blacklist = []

    for word in blacklist:
        lower_blacklist.append(word.lower())

    hits = []

    for record in save:

        path = record["path"]
        path_lower = path.lower()

        for bad_word in lower_blacklist:
            if bad_word in path_lower:
                hit = {}
                hit["timestamp"] = record["timestamp"]
                hit["ip"] = record["ip"]
                hit["path"] = path
                hit["matched"] = bad_word
                hits.append(hit)
                break
    return hits

def evaluate_threat_level(bruteforce_ips, suspicious_hits):
    if not bruteforce_ips and not suspicious_hits:
        return "LOW"
    max_failure = 0
    for ip in bruteforce_ips:
        count = bruteforce_ips[ip]
        if count > max_failure:
            max_failure = count

    hit_count = len(suspicious_hits)

    if max_failure >= 10 or hit_count >= 3:
        return "HIGH"

    return "MEDIUM"

def render_report(log_path, total_lines, records, brute_force, hits, level):
    brute_rows = []
    for ip, count in brute_force.items():
        brute_rows.append([ip, count])

    if not brute_rows:
        brute_rows = [["(none)", "-"]]

    hit_rows = []
    for hit in hits:
        hit_rows.append([
            hit["timestamp"],
            hit["ip"],
            hit["path"],
            hit["matched"],
        ])

    if not hit_rows:
        hit_rows = [["(none)", "-", "-", "-"]]

    output = []
    output.append(f"File: {log_path}")
    output.append(f"Lines: {total_lines} | Parsed: {len(records)}")
    output.append(f"Threat level: {level}")
    output.append("")
    output.append("Brute force:")
    output.append(tabulate(
        brute_rows,
        headers=["IP", "Failures"],
        tablefmt="grid",
    ))
    output.append("")
    output.append("Suspicious paths:")
    output.append(tabulate(
        hit_rows,
        headers=["Time", "IP", "Path", "Matched"],
        tablefmt="grid",
    ))

    return "\n".join(output)

if __name__ == "__main__":
    main()