"""Find brute-force-then-success patterns in an SSH auth log.

Every line of the report cites the log line number it came from, so an
analyst can check each claim against the raw log.
"""
import re
import sys
from collections import defaultdict

FAILED = re.compile(r"^(\w{3} \d\d \S+) .*Failed password for (\S+) from (\S+)")
ACCEPT = re.compile(r"^(\w{3} \d\d \S+) .*Accepted (\w+) for (\S+) from (\S+)")
SUDO = re.compile(r"^(\w{3} \d\d \S+) .*sudo: +(\S+) : .*COMMAND=(.+)$")


def triage(lines, threshold=10):
    fails = defaultdict(list)          # ip -> [(lineno, time, user)]
    events = []
    compromised = {}                   # user -> ip
    for n, line in enumerate(lines, 1):
        if m := FAILED.match(line):
            fails[m[3]].append((n, m[1], m[2]))
        elif m := ACCEPT.match(line):
            ip, user = m[4], m[3]
            if len(fails[ip]) >= threshold:
                first = fails[ip][0]
                events.append((first[0], first[1], f"{len(fails[ip])} failed passwords for {first[2]} from {ip} begin"))
                events.append((n, m[1], f"SUCCESSFUL {m[2]} login as {user} from {ip} after brute force"))
                compromised[user] = ip
        elif (m := SUDO.match(line)) and m[2] in compromised:
            events.append((n, m[1], f"{m[2]} ran as root: {m[3]}"))
    return events


def main(path):
    lines = open(path).read().splitlines()
    events = triage(lines)
    print(f"Scanned {len(lines)} lines. Incident events: {len(events)}")
    for n, t, what in events:
        print(f"  line {n:>4}  {t}  {what}")
    return 1 if events else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "sample/auth.log"))
