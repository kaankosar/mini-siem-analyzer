import re
from typing import List, Dict

# Log formatı: YYYY-MM-DD HH:MM:SS | IP: x.x.x.x | EVENT: ... | USER: ... | DETAIL: ...
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+\|\s+"
    r"IP:\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\|\s+"
    r"EVENT:\s+(?P<event>[A-Z_]+)\s+\|\s+"
    r"USER:\s+(?P<user>\S+)\s+\|\s+"
    r"DETAIL:\s+(?P<detail>.+)$"
)

def parse_log_content(content: str) -> List[Dict]:
    parsed_logs = []
    for line_num, line in enumerate(content.strip().splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        match = LOG_PATTERN.match(line)
        if match:
            entry = match.groupdict()
            entry["line_number"] = line_num
            parsed_logs.append(entry)
    return parsed_logs

def parse_log_file(filepath: str) -> List[Dict]:
    with open(filepath, "r", encoding="utf-8") as file:
        return parse_log_content(file.read())