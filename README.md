# Databricks Serverless Egress IP Firewall Automation

Automated solution for keeping Azure firewall rules in sync with Databricks Serverless Egress IPs published via the public JSON endpoint.

## Background

Starting mid-February 2026, Databricks publishes Serverless Egress IPs in JSON format on a public endpoint. IPs can update **every 2 weeks**, with new IPs becoming active **2 weeks after publication**. Customers must migrate from static IP lists to this automated approach by **May 18, 2026**.

## Components

| File | Description |
|------|-------------|
| `sync_firewall_rules.py` | Main automation script - fetches IPs, diffs, updates Azure firewall |
| `azure_function/` | Azure Functions deployment for scheduled execution |
| `requirements.txt` | Python dependencies |

## Quick Start

```bash
pip install -r requirements.txt
az login

# Dry run (shows what would change, no modifications)
python sync_firewall_rules.py --region eastus --resource-group myRG --dry-run

# Apply changes
python sync_firewall_rules.py --region eastus --resource-group myRG --nsg-name myNSG
```

## Scheduling Options

1. **Azure Functions** (recommended) - Timer trigger, runs weekly
2. **Azure Logic Apps** - Low-code option
3. **Cron job** - `0 0 * * 0` (weekly on Sunday)
4. **Azure Automation Runbook** - For enterprises using Azure Automation
