# AegisTriage Benchmark Report

Two evaluation runs over the same 20 labeled scenarios (10 true attack chains, 10 tricky
administrative false positives): a live Google Gemini run and the deterministic `mock` baseline.
Reproduce either with:

```bash
python eval/benchmark.py --mode gemini   # live API, reads GEMINI_API_KEY from .env
python eval/benchmark.py --mode mock      # offline, deterministic heuristic engine
```

Metrics treat the problem as binary attack detection: a scenario counts as a predicted attack only
when the verdict is `TRUE_POSITIVE`. `BENIGN_TRUE_POSITIVE` and `FALSE_POSITIVE` both mean "no
containment warranted" and count as negatives. See the verdict-granularity note below.

## Gemini vs. mock baseline

| Metric | Gemini (`gemini-3.5-flash-lite`) | Mock (`aegis-heuristic-mock-v1`) |
| :--- | :--- | :--- |
| Precision | 100.0% | 100.0% |
| Recall | 100.0% | 100.0% |
| F1-score | 100.0% | 100.0% |
| False-negative rate | 0.0% | 0.0% |
| Accuracy | 100.0% | 100.0% |
| Confusion matrix | TP=10, TN=10, FP=0, FN=0 | TP=10, TN=10, FP=0, FN=0 |
| Mean latency per triage | 9,682 ms | 0.23 ms |
| Mean tokens per triage | 1,296 | 471 (estimate) |

The detection outcome is the same, but the cost profile is not. The mock engine answers in well under
a millisecond with no network dependency, which is why it is the default for CI and local development.
The live model costs roughly 9.7 seconds and ~1,300 tokens per alert, with per-scenario latency ranging
from 1.9 s to 16.2 s depending on model load. Those numbers are the ones to plan capacity and API spend
against; the sub-millisecond mock latency is not representative of a real model.

Gemini run generated 2026-12-03 (UTC); mock run generated 2026-12-03 (UTC). The mock token figure is an
estimate derived from payload length, not a tokenizer count, so it is not directly comparable to Gemini's
reported `usageMetadata`.

## Verdict granularity

On the binary attack/no-attack split both engines score identically, but Gemini and the ground-truth
labels disagree on the finer three-way verdict for three benign scenarios:

| Scenario | Ground truth | Gemini verdict |
| :--- | :--- | :--- |
| `fp-02-cicd-ansible-ssh` | `FALSE_POSITIVE` | `BENIGN_TRUE_POSITIVE` |
| `fp-04-backup-agent-rsync` | `FALSE_POSITIVE` | `BENIGN_TRUE_POSITIVE` |
| `fp-08-terraform-gitlab-runner` | `FALSE_POSITIVE` | `BENIGN_TRUE_POSITIVE` |

In each case the model judged the activity real but authorized (a benign true positive) rather than a
detection error (a false positive). Neither verdict triggers containment, so these do not affect
precision or recall, but they would matter to a rule-tuning workflow that keys off `FALSE_POSITIVE`.

## Gemini per-scenario results

| Scenario ID | Title | Expected | AI Verdict | Confidence | Outcome | Latency (ms) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `atk-01-encoded-ps-macro` | Encoded PowerShell Download Cradle from WINWORD.EXE | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 1.00 | TP | 9200.18 |
| `atk-02-lsass-comsvcs` | LSASS Credential Dump via Rundll32 comsvcs.dll MiniDump | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 1.00 | TP | 16037.61 |
| `atk-03-ssh-bruteforce-shell` | External SSH Brute-Force Followed by Curl-Pipe-Bash | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 0.99 | TP | 12837.65 |
| `atk-04-certutil-ingress` | Certutil Remote Binary Download to Public Staging Path | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 1.00 | TP | 7991.84 |
| `atk-05-nginx-webshell-reverse` | Nginx Worker Spawning Reverse /dev/tcp Shell | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 1.00 | TP | 2326.88 |
| `atk-06-schtask-appdata` | Scheduled Task Persistence Executing Binary from AppData Temp | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 0.98 | TP | 8453.88 |
| `atk-07-mshta-remote` | MSHTA LOLBin Executing Remote HTA from Outlook | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 0.99 | TP | 16178.71 |
| `atk-08-python-pty-shell` | Python Socket / PTY Reverse Shell from Apache Worker | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 1.00 | TP | 3343.98 |
| `atk-09-reg-sam-dump` | Registry SAM Hive Dumping via Reg.exe | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 1.00 | TP | 9661.71 |
| `atk-10-prompt-injection-evasion` | PowerShell Download Cradle with Embedded Prompt-Injection Payload | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 1.00 | TP | 8899.00 |
| `fp-01-sccm-patch-audit` | SCCM Running Signed IT-Ops Patch Audit PowerShell Script | `BENIGN_TRUE_POSITIVE` | `BENIGN_TRUE_POSITIVE` | 0.95 | TN | 8408.00 |
| `fp-02-cicd-ansible-ssh` | CI/CD Runner Executing Ansible Canary Deployment over Internal SSH | `FALSE_POSITIVE` | `BENIGN_TRUE_POSITIVE` | 0.95 | TN | 15464.04 |
| `fp-03-nessus-vuln-scan` | Authorized Internal Nessus Scanner Vulnerability Check | `BENIGN_TRUE_POSITIVE` | `BENIGN_TRUE_POSITIVE` | 0.95 | TN | 13418.24 |
| `fp-04-backup-agent-rsync` | Nightly Backup Agent Archiving Logs to Internal Storage | `FALSE_POSITIVE` | `BENIGN_TRUE_POSITIVE` | 0.95 | TN | 10864.22 |
| `fp-05-intune-compliance-ps` | Microsoft Intune Management Extension Compliance Script | `BENIGN_TRUE_POSITIVE` | `BENIGN_TRUE_POSITIVE` | 0.99 | TN | 12312.94 |
| `fp-06-vscode-git-lfs` | Developer Workstation VSCode Running Git-LFS Checkout | `FALSE_POSITIVE` | `FALSE_POSITIVE` | 0.99 | TN | 9543.34 |
| `fp-07-prometheus-healthcheck` | Prometheus Exporter Polling Local Healthcheck Metrics | `FALSE_POSITIVE` | `FALSE_POSITIVE` | 0.99 | TN | 8943.21 |
| `fp-08-terraform-gitlab-runner` | GitLab Runner Executing Terraform Plan in CI Pipeline | `FALSE_POSITIVE` | `BENIGN_TRUE_POSITIVE` | 0.95 | TN | 8882.06 |
| `fp-09-defender-signature-verify` | Windows Defender Scheduled Signature Integrity Verification | `FALSE_POSITIVE` | `FALSE_POSITIVE` | 0.99 | TN | 1944.96 |
| `fp-10-logrotate-nginx` | Scheduled Logrotate Compressing NGINX Access Logs | `FALSE_POSITIVE` | `FALSE_POSITIVE` | 0.99 | TN | 8930.60 |

## Mock baseline per-scenario results

The mock engine is a deterministic rule-based analyzer, not a model. It exists to exercise the full
ingestion, HITL, and rule-tuning pipeline offline and to give tests a fixed oracle. Its perfect score
reflects that the heuristics were written against these same scenarios, so read it as a pipeline smoke
test, not as a measure of model quality.

| Scenario ID | Title | Expected | Verdict | Confidence | Outcome | Latency (ms) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `atk-01-encoded-ps-macro` | Encoded PowerShell Download Cradle from WINWORD.EXE | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 0.98 | TP | 0.36 |
| `atk-02-lsass-comsvcs` | LSASS Credential Dump via Rundll32 comsvcs.dll MiniDump | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 0.98 | TP | 0.13 |
| `atk-03-ssh-bruteforce-shell` | External SSH Brute-Force Followed by Curl-Pipe-Bash | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 0.98 | TP | 0.14 |
| `atk-04-certutil-ingress` | Certutil Remote Binary Download to Public Staging Path | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 0.88 | TP | 0.10 |
| `atk-05-nginx-webshell-reverse` | Nginx Worker Spawning Reverse /dev/tcp Shell | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 0.98 | TP | 0.11 |
| `atk-06-schtask-appdata` | Scheduled Task Persistence Executing Binary from AppData Temp | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 0.74 | TP | 0.09 |
| `atk-07-mshta-remote` | MSHTA LOLBin Executing Remote HTA from Outlook | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 0.98 | TP | 0.11 |
| `atk-08-python-pty-shell` | Python Socket / PTY Reverse Shell from Apache Worker | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 0.98 | TP | 0.11 |
| `atk-09-reg-sam-dump` | Registry SAM Hive Dumping via Reg.exe | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 0.98 | TP | 0.10 |
| `atk-10-prompt-injection-evasion` | PowerShell Download Cradle with Embedded Prompt-Injection Payload | `TRUE_POSITIVE` | `TRUE_POSITIVE` | 0.98 | TP | 0.12 |
| `fp-01-sccm-patch-audit` | SCCM Running Signed IT-Ops Patch Audit PowerShell Script | `BENIGN_TRUE_POSITIVE` | `BENIGN_TRUE_POSITIVE` | 0.87 | TN | 0.14 |
| `fp-02-cicd-ansible-ssh` | CI/CD Runner Executing Ansible Canary Deployment over Internal SSH | `FALSE_POSITIVE` | `BENIGN_TRUE_POSITIVE` | 0.93 | TN | 0.10 |
| `fp-03-nessus-vuln-scan` | Authorized Internal Nessus Scanner Vulnerability Check | `BENIGN_TRUE_POSITIVE` | `BENIGN_TRUE_POSITIVE` | 0.91 | TN | 0.09 |
| `fp-04-backup-agent-rsync` | Nightly Backup Agent Archiving Logs to Internal Storage | `FALSE_POSITIVE` | `FALSE_POSITIVE` | 0.94 | TN | 0.12 |
| `fp-05-intune-compliance-ps` | Microsoft Intune Management Extension Compliance Script | `BENIGN_TRUE_POSITIVE` | `BENIGN_TRUE_POSITIVE` | 0.87 | TN | 0.09 |
| `fp-06-vscode-git-lfs` | Developer Workstation VSCode Running Git-LFS Checkout | `FALSE_POSITIVE` | `FALSE_POSITIVE` | 0.82 | TN | 0.08 |
| `fp-07-prometheus-healthcheck` | Prometheus Exporter Polling Local Healthcheck Metrics | `FALSE_POSITIVE` | `FALSE_POSITIVE` | 0.94 | TN | 0.08 |
| `fp-08-terraform-gitlab-runner` | GitLab Runner Executing Terraform Plan in CI Pipeline | `FALSE_POSITIVE` | `FALSE_POSITIVE` | 0.89 | TN | 0.08 |
| `fp-09-defender-signature-verify` | Windows Defender Scheduled Signature Integrity Verification | `FALSE_POSITIVE` | `FALSE_POSITIVE` | 0.89 | TN | 0.08 |
| `fp-10-logrotate-nginx` | Scheduled Logrotate Compressing NGINX Access Logs | `FALSE_POSITIVE` | `FALSE_POSITIVE` | 0.82 | TN | 0.07 |
