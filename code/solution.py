# [Brian Dobrott] - Final Project (Incident Response CTF)
import urllib.request
import json
import re
import csv
import io
import base64
import hashlib
from datetime import datetime

# Instructor's public evidence repository (Raw URL)
REPO_BASE_URL = "https://raw.githubusercontent.com/profdan-dc/final-project/refs/heads/main/itsc-1342-cc"


class IncidentInvestigator:
    def __init__(self, repo_base_url, analyst_badge_id):
        self.repo_base_url = repo_base_url.rstrip("/") + "/"
        self.analyst_badge_id = str(analyst_badge_id).strip()

    def fetch_file(self, filename):
        """Helper method: downloads and returns the raw text of a file from the evidence repo."""
        url = self.repo_base_url + filename
        with urllib.request.urlopen(url) as response:
            return response.read().decode("utf-8")

    def stage1_find_user(self):
        """
        70% Milestone:
        1. Fetch 'network_capture.json' using self.fetch_file() and parse it as JSON.
        2. Use RegEx to locate all leaked SSH keys (ssh-rsa ...).
        3. Filter for the key belonging to the '@sec-ops.local' domain.
        4. Return ONLY the username portion (before the '@').
        """
        data = json.loads(self.fetch_file("network_capture..json"))
        pattern = re.compile(r"ssh-rsa\s+\S+\s+(\S+)@(\S+)")
        for frame in data:
            for user, domain in pattern.findall(frame.get("raw_stream", "")):
                if domain == "sec-ops.local":
                    return user

        return None

    def stage2_decode_event(self, username):
        """
        80% Milestone:
        1. Fetch 'user_sessions.csv' using self.fetch_file() and parse it with csv.DictReader(io.StringIO(...)).
        2. Collect all rows belonging to `username` into a list.
        3. Use datetime.strptime() to find the MOST RECENT session for that user.
        4. Base64-decode that session's encoded token and return the decoded Event ID string.
        """
        text = self.fetch_file("user_sessions.csv")
        reader = csv.DictReader(io.StringIO(text))
        rows = [r for r in reader if r["acct_handle"].strip() == username]
        if not rows:
            return None
        latest = max(
            rows,
            key=lambda r: datetime.strptime(r["login_ts"].strip(), "%Y-%m-%d %H:%M:%S"),
        )
        return base64.b64decode(latest["b64_blob"].strip()).decode("utf-8")                        

    def stage3_parse_log(self, event_id):
        """
        90% Milestone:
        1. Fetch 'auth_server.log' using self.fetch_file().
        2. Find the log line containing `event_id`.
        3. Extract the payload_id value (e.g., EXFIL_KEY_...) from that line.
        4. Extract the log's timestamp and reformat it to 'YYYY-MM-DD' using datetime.
        5. Return a tuple: (secret_key, clean_date)
        """
        log_text = self.fetch_file("auth_server.log")
        for line in log_text.splitlines():
            if re.search(r"ref=" + re.escape(event_id) + r"\b", line):
                payload = re.search(r"payload_id=(\S+)", line).group(1)
                ts = re.search(r"\[(.+?)\]", line).group(1)
                clean_date = datetime.strptime(ts, "%b %d %Y %H:%M:%S").strftime("%Y-%m-%d")
                return (payload, clean_date)
        return None

    def stage4_generate_flag(self, username, event_id, secret_key, clean_date):
        """
        100% Milestone:
        1. Combine the evidence into a single pipe-delimited string:
           f"{username}|{event_id}|{secret_key}|{clean_date}|{self.analyst_badge_id}"
        2. Return the lowercase SHA-256 hex digest of that string.
        """
        raw = f"{username}|{event_id}|{secret_key}|{clean_date}|{self.analyst_badge_id}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


if __name__ == "__main__":
    # Chain of Custody: Replace "000000" with your college CWID before generating your final report!
    my_badge_id = "290803617"

    inv = IncidentInvestigator(REPO_BASE_URL, my_badge_id)
    user = inv.stage1_find_user()
    evt = inv.stage2_decode_event(user)
    secret, date_str = inv.stage3_parse_log(evt)
    final_flag = inv.stage4_generate_flag(user, evt, secret, date_str)

    print(f"Analyst Badge ID : {my_badge_id}")
    print(f"Compromised User : {user}")
    print(f"Event Reference  : {evt}")
    print(f"Exfiltrated Key  : {secret} (Date: {date_str})")
    print(f"FINAL SHA256 FLAG: {final_flag}")