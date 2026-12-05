import re

PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?P<ip>\S+)\s+"
    r"(?P<status>SUCCESS|FAILED)\s+"
    r"user=(?P<username>\S+)\s+"
    r"path=(?P<path>\S+)\s*$"
)

DEFAULT_BLACKLIST = [
    "/.env",
    "/wp-admin",
    "/etc/passwd",
    "select * from",
]


def main():
    with open("sample.log" , encoding="utf-8", errors="replace") as f :
        line = f.readlines()
    save = parse_log_lines(line)
    print(f"Parsed {len(save)} records")
    for i in save[:3]:
        print(i)

def parse_log_lines(lines:list[str])-> list[dict]:
    save = []
    for l in lines:
        match = PATTERN.match(l.strip())
        if match :
            save.append(match.groupdict())
    return save

if __name__ == "__main__":
    main()