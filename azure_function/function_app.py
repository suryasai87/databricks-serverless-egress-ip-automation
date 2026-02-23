"""
Azure Function: Databricks Serverless Egress IP Sync

Timer-triggered function that runs weekly to sync Databricks serverless
egress IPs with Azure NSG and/or storage account firewall rules.

Deployment:
    1. Create Azure Function App (Python 3.11+)
    2. Set Application Settings (environment variables)
    3. Deploy this function

Required Application Settings:
    DATABRICKS_IP_RANGES_URL  - Public JSON endpoint URL
    AZURE_REGION              - Azure region (e.g., eastus)
    AZURE_SUBSCRIPTION_ID     - Subscription ID
    RESOURCE_GROUP            - Resource group name
    NSG_NAME                  - (Optional) NSG to update
    NSG_RULE_NAME             - (Optional) NSG rule name
    STORAGE_ACCOUNT           - (Optional) Storage account to update
    SLACK_WEBHOOK_URL         - (Optional) Slack webhook for notifications
"""

import json
import logging
import os
from datetime import datetime, timezone

import azure.functions as func
import requests

app = func.FunctionApp()

# Run every Sunday at 2:00 AM UTC (weekly)
SCHEDULE = "0 0 2 * * 0"


@app.timer_trigger(schedule=SCHEDULE, arg_name="timer", run_on_startup=False)
def sync_databricks_egress_ips(timer: func.TimerRequest) -> None:
    """Timer-triggered function to sync Databricks serverless egress IPs."""
    logging.info("Databricks Egress IP Sync triggered at %s", datetime.now(timezone.utc))

    if timer.past_due:
        logging.warning("Timer is past due - running catch-up sync")

    # Load config from Application Settings
    config = {
        "endpoint": os.environ.get(
            "DATABRICKS_IP_RANGES_URL",
            "https://ip-ranges.databricks.com/ip-ranges.v1.json",
        ),
        "region": os.environ["AZURE_REGION"],
        "subscription_id": os.environ["AZURE_SUBSCRIPTION_ID"],
        "resource_group": os.environ["RESOURCE_GROUP"],
        "nsg_name": os.environ.get("NSG_NAME"),
        "nsg_rule_name": os.environ.get("NSG_RULE_NAME", "AllowDatabricksServerlessEgress"),
        "storage_account": os.environ.get("STORAGE_ACCOUNT"),
    }

    try:
        # 1. Fetch latest IPs
        resp = requests.get(config["endpoint"], timeout=30)
        resp.raise_for_status()
        ip_ranges = resp.json()

        # 2. Extract Azure outbound CIDRs for target region
        region = config["region"].lower()
        cidrs = []
        for prefix_group in ip_ranges.get("prefixes", []):
            if (
                prefix_group.get("platform", "").lower() == "azure"
                and prefix_group.get("type", "").lower() == "outbound"
                and prefix_group.get("region", "").lower() == region
            ):
                cidrs.extend(prefix_group.get("ipv4Prefixes", []))

        cidrs = sorted(set(cidrs))
        logging.info("Found %d egress CIDRs for azure/%s", len(cidrs), region)

        if not cidrs:
            logging.warning("No CIDRs found for region %s", region)
            return

        # 3. Update NSG if configured
        if config["nsg_name"]:
            from azure.identity import DefaultAzureCredential
            from azure.mgmt.network import NetworkManagementClient
            from azure.mgmt.network.models import (
                SecurityRule,
                SecurityRuleAccess,
                SecurityRuleDirection,
                SecurityRuleProtocol,
            )

            credential = DefaultAzureCredential()
            network_client = NetworkManagementClient(
                credential, config["subscription_id"]
            )

            rule = SecurityRule(
                protocol=SecurityRuleProtocol.ASTERISK,
                source_address_prefixes=cidrs,
                destination_address_prefix="*",
                source_port_range="*",
                destination_port_range="*",
                access=SecurityRuleAccess.ALLOW,
                priority=200,
                direction=SecurityRuleDirection.INBOUND,
                description=f"Databricks Serverless Egress (auto-synced {datetime.now(timezone.utc).strftime('%Y-%m-%d')})",
            )

            poller = network_client.security_rules.begin_create_or_update(
                config["resource_group"],
                config["nsg_name"],
                config["nsg_rule_name"],
                rule,
            )
            poller.result()
            logging.info("NSG rule '%s' updated with %d CIDRs", config["nsg_rule_name"], len(cidrs))

        # 4. Update storage account if configured
        if config["storage_account"]:
            from azure.identity import DefaultAzureCredential
            from azure.mgmt.storage import StorageManagementClient
            from azure.mgmt.storage.models import IPRule

            credential = DefaultAzureCredential()
            storage_client = StorageManagementClient(
                credential, config["subscription_id"]
            )

            account = storage_client.storage_accounts.get_properties(
                config["resource_group"], config["storage_account"]
            )
            network_rules = account.network_rule_set
            network_rules.ip_rules = [
                IPRule(ip_address_or_range=cidr, action="Allow") for cidr in cidrs
            ]

            storage_client.storage_accounts.update(
                config["resource_group"],
                config["storage_account"],
                {"network_rule_set": network_rules},
            )
            logging.info(
                "Storage account '%s' firewall updated with %d CIDRs",
                config["storage_account"],
                len(cidrs),
            )

        # 5. Send Slack notification if configured
        slack_url = os.environ.get("SLACK_WEBHOOK_URL")
        if slack_url:
            requests.post(
                slack_url,
                json={
                    "text": (
                        f":white_check_mark: Databricks Egress IP Sync Complete\n"
                        f"Region: {region} | CIDRs: {len(cidrs)}\n"
                        f"Updated: "
                        + (f"NSG={config['nsg_name']} " if config["nsg_name"] else "")
                        + (f"Storage={config['storage_account']}" if config["storage_account"] else "")
                    )
                },
                timeout=10,
            )

        logging.info("Sync completed successfully.")

    except Exception:
        logging.exception("Failed to sync Databricks egress IPs")
        raise
