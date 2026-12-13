# Level52 CLI Deluxe

AI-powered penetration testing automation for authorized security assessments. The CLI coordinates local security tools and a configured language model.

## Quick Start (Kali Linux)

Prerequisites: Python 3.11 or newer, Git, and a container runtime if you plan to use containerized ZAP.

```bash
git clone https://github.com/steveschofield/level52-cli-deluxe
cd level52-cli-deluxe
python3 -m venv venv
source venv/bin/activate
./setup.sh 2>&1 | tee setup.log
python -m cli.main init
python -m cli.main workflow list
```

Set the model endpoint and testing limits in `config/guardian.yaml` before a live run. The repository configuration currently sets `pentest.safe_mode: false`; change it to `true` for a constrained first test.

Run a workflow against an authorized target:

```bash
python -m cli.main workflow run --name recon --target <approved-target>
python -m cli.main workflow run --name web --target https://<approved-web-target>
python -m cli.main workflow run --name network --target <approved-host-or-network>
python -m cli.main workflow run --name autonomous --target <approved-target>
```

---

## 🔧 Enterprise Configuration

### AI Provider Setup

Configure an AI provider in your `config/guardian.yaml`:

```yaml
# config/guardian.yaml
ai:
  provider: ollama
  model: "llama3.1:8b"
  base_url: "http://127.0.0.1:11434"
```

### Security & Compliance

- **Audit Logging**: All AI decisions and tool executions logged
- **Scope Validation**: Configure authorized targets and blacklisted ranges before scanning
- **Safe Mode**: Enable `pentest.safe_mode` to block selected risky tool options
- **Session Tracking**: Complete audit trail for compliance

### Tool Installation

Run the automated setup script:

```bash
./setup.sh 2>&1 | tee setup-tools.log
```

Missing tools will be logged with installation commands.

---

## 📊 Usage Workflows

### Network Assessment

```bash
python -m cli.main workflow run --name network --target <target-ip-or-range>
```

### Web Application Testing

```bash
python -m cli.main workflow run --name web --target https://<target-domain>
```

### Reconnaissance Only

```bash
python -m cli.main workflow run --name recon --target <target>
python -m cli.main workflow run --name recon_quick --target <target>
python -m cli.main workflow run --name quick_vuln_scan --target https://<target-domain>
python -m cli.main workflow run --name wordpress_audit --target https://<target-domain>
```

### AI-Driven Autonomous Testing

```bash
python -m cli.main workflow run --name autonomous --target <target>
```

### Automatic Exploitation

Guardian can automatically attempt exploitation when vulnerabilities are discovered. This feature is **disabled by default** for safety.

**⚠️ WARNING**: Only use auto-exploit in authorized testing environments with explicit permission.

#### Enable via Configuration

Edit `config/guardian.yaml`:

```yaml
exploits:
  enabled: true
  auto_exploit: true  # Enable automatic exploitation
  auto_exploit_require_confirmation: true  # Prompt before each exploit
  auto_exploit_min_severity: "critical"  # Only exploit critical findings
  auto_exploit_max_attempts: 5  # Max exploits per session
```

#### Enable via CLI Flags

```bash
# With confirmation prompts (recommended)
python -m cli.main workflow run --name web --target <target> --auto-exploit

# Without confirmation (dangerous - use with caution)
python -m cli.main workflow run --name web --target <target> --auto-exploit --auto-exploit-no-confirm

# Works with all workflow commands
python -m cli.main recon --domain <target> --auto-exploit
```

#### How It Works

1. **Finding Detection**: When a vulnerability is found (e.g., CVE-2021-12345)
2. **Severity Filter**: Only findings meeting the minimum severity are considered
3. **Exploit Matching**: Guardian searches local Metasploit and Exploit-DB for matching exploits
4. **Confirmation** (if enabled): User is prompted before each exploit attempt
5. **Execution**: Metasploit module is executed against the target
6. **Logging**: Exploitation attempts and results are recorded in findings

#### Configuration Options

| Option                                | Default                             | Description                                                               |
| ------------------------------------- | ----------------------------------- | ------------------------------------------------------------------------- |
| `auto_exploit`                      | `false`                           | Enable/disable automatic exploitation                                     |
| `auto_exploit_require_confirmation` | `true`                            | Require user approval before each exploit                                 |
| `auto_exploit_min_severity`         | `"critical"`                      | Minimum severity to exploit (`critical`, `high`, `medium`, `low`) |
| `auto_exploit_max_attempts`         | `5`                               | Maximum exploitation attempts per session                                 |
| `exploitdb_path`                    | `/usr/share/exploitdb`            | Path to local Exploit-DB repository                                       |
| `metasploit_path`                   | `/usr/share/metasploit-framework` | Path to Metasploit installation                                           |

#### Safety Features

- **Disabled by default**: Must be explicitly enabled
- **Confirmation prompts**: User must approve each exploit (unless disabled)
- **Severity filtering**: Only exploit findings above configured severity
- **Attempt limits**: Maximum number of exploits per session
- **Full logging**: All exploitation attempts recorded in session logs
- **Safe mode respect**: Works with existing `pentest.safe_mode` settings

---

## 📋 Reports & Outputs

Each scan generates:

- **HTML Report**: `reports/report_<session>.html`
- **Markdown Report**: `reports/report_<session>.md`
- **Tool Commands**: `reports/payloads_<session>.txt` (for manual verification)
- **Discovered URLs**: `reports/urls_<session>.txt` (for proxy/ZAP import)
- **Session Data**: `reports/session_<session>.json` (full audit trail)

Treat generated findings as leads. For Nikto, ffuf, and Gobuster path findings, Level52 makes bounded same-origin GET requests and compares each response with a random nonexistent path. An identical HTTP 200 HTML response is marked as an SPA fallback false positive, kept in the session audit trail, and excluded from active findings. Distinct responses remain unverified until their content is inspected. This check covers at most six distinct paths per tool result and reads at most 64 KiB per response. Review raw tool output before using the AI report; browser-side routes and API calls still need browser or proxy observation.

For a browser-rendered SPA, capture traffic through Burp Proxy and export a redacted Burp MCP route report. Pass that report to a workflow with `--burp-routes /path/to/redacted-routes.json`. Level52 accepts only the route-summary format (`source: burp-proxy-http-history`), verifies the workflow target origin, and imports observed GET URLs while skipping static assets and redacted `{id}` paths. It does not import raw HTTP requests, responses, cookies, or POST bodies. The route report is optional; captured routes still require response review before making security claims.

The built-in deserialization scanner makes passive GET requests only. Its response markers are informational leads, and a response with no deterministic marker produces no deserialization finding. It cannot establish an exploitable sink or remote code execution without separate verification.

---

## 🛠️ Tool Arsenal

Tool coverage below reflects the implemented `tools/*.py` modules in this repo.
For execution order and usage by workflow, see `workflows/`.

**Network, Recon, and Enumeration**

- `amass`, `asnmap`, `dnsrecon`, `dnsx`, `ffuf`, `httpx`, `masscan`, `naabu`, `nmap`, `nuclei`, `onesixtyone`, `puredns`, `shuffledns`, `showmount`, `smbclient`, `snmpwalk`, `subfinder`, `subjs`, `waybackurls`, `whois`

**Web, API, and AppSec Testing**

- `arjun`, `cmseek`, `commix`, `cors_scanner`, `csrf_tester`, `dalfox`, `deserialization_scanner`, `feroxbuster`, `graphql_cop`, `idor_scanner`, `jwt_tool`, `linkfinder`, `nikto`, `paramspider`, `retire`, `schemathesis`, `sqlmap`, `sslyze`, `ssrf_scanner`, `testssl`, `upload_scanner`, `wafw00f`, `whatweb`, `wpscan`, `xnlinkfinder`, `xsstrike`, `xxe_scanner`, `zap`

**Infrastructure, Secrets, and Code Analysis**

- `bloodhound`, `enum4linux`, `enum4linux_ng`, `error_detector`, `gitleaks`, `godeye`, `headers`, `hydra`, `metasploit`, `semgrep`, `trivy`, `trufflehog`, `auth_scanner`, `cookie_analyzer`

**Platform Notes:**

- **Kali Linux**: All tools supported

---

## 🔍 Troubleshooting

### Common Issues

**"Unable to locate credentials"**

Ensure your chosen provider credentials are set in the environment (see `docs/CONFIGURATION.md`).

**Enterprise Authentication**

- **SSO Users**: Authenticate via your identity provider before running Guardian
- **Helper Script**: Use `./scripts/auth-check.sh` to verify authentication status

**Missing Tools**

```bash
# Check what's available
python -m cli.main workflow list
# Install missing tools
./setup.sh
```

**masscan permission denied**

`masscan` needs raw socket access. `./setup.sh` attempts to set capabilities; if it still fails, run:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip "$(command -v masscan)"
```

**Kali Linux Compatibility**

- Ensure required tools are installed via `./setup.sh` before running workflows.

---

## 📞 Internal Support

- **Issues**: Create ticket in internal issue tracker
- **Documentation**: See `docs/` directory
- **Tool Development**: See `docs/TOOLS_DEVELOPMENT_GUIDE.md`
- **Setup Issues**: See `STREAMLINING.md` for modern tool stack and fixes

---

## 🔒 Security Notes

- **Authorized Use Only**: Ensure proper authorization before scanning
- **Network Policies**: Verify firewall/proxy compatibility
- **Data Handling**: All scan data stored locally in `reports/`
- **Audit Trail**: Complete logging enabled by default

---

**Guardian Enterprise** - Intelligent Security Assessment for Internal Teams
