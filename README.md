# Log Injection Demo

A research demo showing how log injection attacks work.

## 1. What is log injection?
Applications often write user-supplied data straight into their logs, for example:

```
2026-11-02 10:15:01 INFO Failed logthemin for user: <whatever the user typed>
```

If the application doesn't validate or encode that data, an attacker can control
part of the log file. OWASP ([Log Injection](https://owasp.org/www-community/attacks/Log_Injection)) lists several consequences, some of which are listed below:

### 1.1 Forged log entries

Most plain-text logs treat a **newline (CR `\r` / LF `\n`)** as the boundary between
events. When user input containing line-break characters gets written verbatim,
one request can produce what looks like *several* log lines. The extra lines can
copy the application's real log format, so a human reader or a log parser
can't tell them apart from genuine events.

### 1.2 Masking malicious behavior

Forged entries can be used to:
- Hide activity by adding misleading entries 
- Pollute the logs
- Frame another user/IP 

### 1.3 Possible Attacks
- Cross-site scripting (XSS)
- Command injection: scripts that pass log fields to a shell
  (`os.system`, backticks, `eval`) can be made to run commands.
- Terminal escape sequences

### 1.4 How it looks in ELK

In this demo, the application writes to a log file, Logstash splits the file
into events (one per line) and parses each line with a grok pattern,
Elasticsearch stores the events, and Kibana lets you search them.
With the vulnerable application, one injected request shows up in Kibana as
several separate, correctly parsed events, and nothing marks the fake ones as
fake.
## 2. Defensive programming

| Technique | What it does |
|---|---|
| **Neutralize line breaks** | Replace or escape `\r`, `\n` and other control characters (e.g. `\n` → `\\n`) before logging, so one input is always one log line. |
| **Structured logging (JSON)** | Log events as JSON objects with user input in its own field. The JSON encoder escapes control characters, so input can't break out of its field or forge a new event. |
| **Input validation** | Allow-list what's valid (e.g. usernames match `^[A-Za-z0-9_.-]{1,32}$`) and reject everything else *before* it reaches the log. |
| **Length limits** | Truncate logged values so attackers can't flood the logs. |
| **Encode on output** | Log viewers must HTML-encode log content when they display it (Kibana does this by default; custom dashboards often don't). |
| **Never execute log data** | Don't pass log content to a shell, `eval`, or a template engine. |
| **Protect log integrity** | Ship logs off the host quickly, restrict write access, and consider append-only storage or signing, so tampering can be detected. |

Python example of the vulnerable and fixed patterns:
```python
# ]raw user input is written straight into a text log
logger.info("Failed login for user: %s", username)

# neutralize control characters
def sanitize(value: str, max_len: int = 64) -> str:
    value = value.replace("\r", "\\r").replace("\n", "\\n")
    value = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in value)
    return value[:max_len]

logger.info("Failed login for user: %s", sanitize(username))

# BEST: structured JSON logging, user input kept in its own field
logger.info(json.dumps({"event": "login_failed", "username": username}))
```

## 3. Installation (Ubuntu 24.04)
### 3.1 Docker and Docker Compose
ELK and the demo app run in containers.

```bash
sudo apt update
sudo apt install -y docker.io docker-compose-v2   # or: docker-compose (v1, standalone)

# Let your user run docker without sudo (log out and back in afterwards)
sudo usermod -aG docker "$USER"

# Check
docker --version
docker compose version      # v2 plugin
# or
docker-compose --version    # v1 standalone
```
Windows/macOS: install [Docker Desktop](https://docs.docker.com/get-docker/) (includes Compose)

**Elasticsearch requirement:
```bash
sudo sysctl -w vm.max_map_count=262144
# make it permanent:
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-elasticsearch.conf
```

### 3.2 ELK stack

Elastic publishes official images:
```bash
docker pull docker.elastic.co/elasticsearch/elasticsearch:8.15.0
docker pull docker.elastic.co/logstash/logstash:8.15.0
docker pull docker.elastic.co/kibana/kibana:8.15.0
```
start docker group. first add current user to docker group and logout and back in 
```
sudo usermod -aG docker $USER
sudo docker-compose up -d --build
```
`docker-compose.yml` will start all three. Once running:
### 3.3 Python dependencies

```bash
sudo apt install -y python3 python3-venv python3-pip
python3 -m venv .venv
source .venv/bin/activate
pip install flask
```

### 3.4 Burp Suite
1. Download the **Community Edition**  from
   <https://portswigger.net/burp/communitydownload>.
2. Install it:
   ```bash
   chmod +x burpsuite_community_linux_*.sh
   ./burpsuite_community_linux_*.sh
   ```
3. Start Burp → **Proxy → Intercept**, then either use Burp's built-in browser
   ("Open browser").
4. Use **Repeater** (Ctrl+R on a captured request) to edit and resend requests.
   In Repeater's Inspector or Hex view you can see and edit special characters
   like CR/LF exactly.

| Service | URL |
|---|---|
| Vulnerable app | <http://127.0.0.1:5001> |
| Secure app | <http://127.0.0.1:5002> |
| Kibana | <http://127.0.0.1:5601> |
| Elasticsearch | <http://127.0.0.1:9200> |

### commands

```bash
docker-compose up -d --build                 # first run pulls ~2 GB of images
./scripts/setup_kibana.sh                    # create data views demo-vulnerable / demo-secure
python3 scripts/normal_traffic.py 20         # benign baseline traffic
tail -f logs/vulnerable.log logs/secure.log  # watch the raw log files
cd app && ../.venv/bin/python -m unittest -v test_secure_logging   # test the defenses
curl -X DELETE 'http://127.0.0.1:9200/demo-*'  # clear indices before re-running
```
