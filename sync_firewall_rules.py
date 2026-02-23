#!/usr/bin/env python3
"""
Databricks Serverless Egress IP Firewall Sync Automation

Fetches the latest Databricks serverless egress IPs from the public JSON endpoint
and updates Azure NSG rules / storage account firewall rules accordingly.

Usage:
    # Dry run - see what would change
    python sync_firewall_rules.py --region eastus --resource-group myRG --dry-run

    # Update NSG rules
    python sync_firewall_rules.py --region eastus --resource-group myRG \
        --nsg-name myNSG --rule-name AllowDatabricksServerless

    # Update storage account firewall
    python sync_firewall_rules.py --region eastus --resource-group myRG \
        --storage-account myStorageAccount

    # Update both NSG and storage account
    python sync_firewall_rules.py --region eastus --resource-group myRG \
        --nsg-name myNSG --storage-account myStorageAccount

Author: Databricks Field Engineering
Date: February 2026
"""

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from ipaddress import IPv4Network
from pathlib import Path

import requests

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Public JSON endpoint for Databricks IP ranges (served via CloudFront)
# NOTE: Replace with the actual URL once published by Databricks (mid-Feb 2026).
# The URL will be communicated via email to enrolled customers.
# Format: https://<cloudfront-distribution>.cloudfront.net/ip-ranges.v1.json
IP_RANGES_ENDPOINT = os.environ.get(
    "DATABRICKS_IP_RANGES_URL",
    "https://ip-ranges.databricks.com/ip-ranges.v1.json",
)

# Local cache file to detect changes between runs
CACHE_DIR = Path.home() / ".databricks" / "ip-ranges-cache"
CACHE_FILE = CACHE_DIR / "last-known-ip-ranges.json"

# Azure region name mapping (Databricks region -> Azure region)
# The JSON uses Azure region names directly (e.g., "eastus", "westeurope")
REGION_ALIASES = {
    "east-us": "eastus",
    "east-us-2": "eastus2",
    "west-us": "westus",
    "west-us-2": "westus2",
    "west-us-3": "westus3",
    "central-us": "centralus",
    "north-central-us": "northcentralus",
    "south-central-us": "southcentralus",
    "west-europe": "westeurope",
    "north-europe": "northeurope",
    "uk-south": "uksouth",
    "uk-west": "ukwest",
    "east-asia": "eastasia",
    "southeast-asia": "southeastasia",
    "japan-east": "japaneast",
    "japan-west": "japanwest",
    "australia-east": "australiaeast",
    "australia-southeast": "australiasoutheast",
    "canada-central": "canadacentral",
    "canada-east": "canadaeast",
    "brazil-south": "brazilsouth",
    "korea-central": "koreacentral",
    "france-central": "francecentral",
    "uae-north": "uaenorth",
    "south-africa-north": "southafricanorth",
    "switzerland-north": "switzerlandnorth",
    "germany-west-central": "germanywestcentral",
    "norway-east": "norwayeast",
    "sweden-central": "swedencentral",
    "qatar-central": "qatarcentral",
    "poland-central": "polandcentral",
    "italy-north": "italynorth",
    "israel-central": "israelcentral",
}


# ---------------------------------------------------------------------------
# Fetch & Parse IP Ranges
# ---------------------------------------------------------------------------


def fetch_ip_ranges(endpoint: str) -> dict:
    """Fetch the latest IP ranges JSON from the Databricks public endpoint."""
    logger.info("Fetching IP ranges from %s", endpoint)
    resp = requests.get(endpoint, timeout=30)
    resp.raise_for_status()
    data = resp.json()
    logger.info(
        "Retrieved IP ranges (schema v%s, timestamp %s)",
        data.get("schemaVersion", "unknown"),
        datetime.fromtimestamp(
            data.get("timestampSeconds", 0), tz=timezone.utc
        ).isoformat(),
    )
    return data


def normalize_region(region: str) -> str:
    """Normalize region name to match JSON format."""
    region_lower = region.lower().strip()
    return REGION_ALIASES.get(region_lower, region_lower)


def extract_egress_ips(
    ip_ranges: dict, platform: str = "azure", region: str = None
) -> list[str]:
    """
    Extract outbound (egress) IPv4 CIDRs for a given platform and region.

    JSON schema (from Databricks Public IP Ranges Operations Guide):
    {
        "timestampSeconds": 1770871875,
        "schemaVersion": "1.0",
        "prefixes": [
            {
                "platform": "azure",
                "region": "eastus",
                "service": "Databricks",
                "type": "outbound",
                "ipv4Prefixes": ["x.x.x.x/y", ...],
                "ipv6Prefixes": []
            }
        ]
    }
    """
    cidrs = []
    normalized_region = normalize_region(region) if region else None

    for prefix_group in ip_ranges.get("prefixes", []):
        if prefix_group.get("platform", "").lower() != platform.lower():
            continue
        if prefix_group.get("type", "").lower() != "outbound":
            continue
        if normalized_region and prefix_group.get("region", "").lower() != normalized_region:
            continue

        cidrs.extend(prefix_group.get("ipv4Prefixes", []))

    # Deduplicate and sort
    unique_cidrs = sorted(set(cidrs), key=lambda c: IPv4Network(c))
    logger.info(
        "Found %d unique egress CIDRs for platform=%s region=%s",
        len(unique_cidrs),
        platform,
        region or "all",
    )
    return unique_cidrs


# ---------------------------------------------------------------------------
# Change Detection
# ---------------------------------------------------------------------------


def load_cached_ips() -> list[str] | None:
    """Load previously cached IP list."""
    if not CACHE_FILE.exists():
        return None
    try:
        data = json.loads(CACHE_FILE.read_text())
        return data.get("cidrs", [])
    except (json.JSONDecodeError, KeyError):
        return None


def save_cached_ips(cidrs: list[str], region: str) -> None:
    """Cache the current IP list for future comparison."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    CACHE_FILE.write_text(
        json.dumps(
            {
                "cidrs": cidrs,
                "region": region,
                "fetched_at": datetime.now(timezone.utc).isoformat(),
            },
            indent=2,
        )
    )


def compute_diff(
    old_cidrs: list[str] | None, new_cidrs: list[str]
) -> tuple[list[str], list[str]]:
    """Compute added and removed CIDRs."""
    if old_cidrs is None:
        return new_cidrs, []
    old_set = set(old_cidrs)
    new_set = set(new_cidrs)
    added = sorted(new_set - old_set, key=lambda c: IPv4Network(c))
    removed = sorted(old_set - new_set, key=lambda c: IPv4Network(c))
    return added, removed


# ---------------------------------------------------------------------------
# Azure NSG Update
# ---------------------------------------------------------------------------


def update_nsg_rules(
    subscription_id: str,
    resource_group: str,
    nsg_name: str,
    rule_name: str,
    cidrs: list[str],
    priority: int,
    dry_run: bool = False,
) -> None:
    """Update Azure NSG inbound rule to allow Databricks serverless egress IPs."""
    from azure.identity import DefaultAzureCredential
    from azure.mgmt.network import NetworkManagementClient
    from azure.mgmt.network.models import (
        SecurityRule,
        SecurityRuleAccess,
        SecurityRuleDirection,
        SecurityRuleProtocol,
    )

    credential = DefaultAzureCredential()
    network_client = NetworkManagementClient(credential, subscription_id)

    logger.info(
        "Updating NSG rule '%s' in NSG '%s' (RG: %s) with %d CIDRs",
        rule_name,
        nsg_name,
        resource_group,
        len(cidrs),
    )

    if dry_run:
        logger.info("[DRY RUN] Would set source_address_prefixes to: %s", cidrs)
        return

    rule = SecurityRule(
        protocol=SecurityRuleProtocol.ASTERISK,
        source_address_prefixes=cidrs,
        destination_address_prefix="*",
        source_port_range="*",
        destination_port_range="*",
        access=SecurityRuleAccess.ALLOW,
        priority=priority,
        direction=SecurityRuleDirection.INBOUND,
        description=f"Allow Databricks Serverless Egress IPs (auto-updated {datetime.now(timezone.utc).strftime('%Y-%m-%d')})",
    )

    poller = network_client.security_rules.begin_create_or_update(
        resource_group, nsg_name, rule_name, rule
    )
    result = poller.result()
    logger.info("NSG rule updated successfully: %s (provisioning: %s)", result.name, result.provisioning_state)


# ---------------------------------------------------------------------------
# Azure Storage Account Firewall Update
# ---------------------------------------------------------------------------


def update_storage_firewall(
    subscription_id: str,
    resource_group: str,
    storage_account: str,
    cidrs: list[str],
    dry_run: bool = False,
) -> None:
    """Update Azure Storage Account network rules to allow Databricks egress IPs."""
    from azure.identity import DefaultAzureCredential
    from azure.mgmt.storage import StorageManagementClient
    from azure.mgmt.storage.models import IPRule

    credential = DefaultAzureCredential()
    storage_client = StorageManagementClient(credential, subscription_id)

    logger.info(
        "Updating storage account '%s' firewall (RG: %s) with %d CIDRs",
        storage_account,
        resource_group,
        len(cidrs),
    )

    # Get current storage account properties
    account = storage_client.storage_accounts.get_properties(
        resource_group, storage_account
    )
    current_rules = account.network_rule_set

    if dry_run:
        current_ips = {r.ip_address_or_range for r in (current_rules.ip_rules or [])}
        new_ips = set(cidrs)
        to_add = new_ips - current_ips
        to_remove = current_ips - new_ips
        logger.info("[DRY RUN] Current Databricks IPs in firewall: %d", len(current_ips & new_ips))
        logger.info("[DRY RUN] IPs to ADD: %s", sorted(to_add) if to_add else "none")
        logger.info("[DRY RUN] Stale Databricks IPs to consider removing: %s", sorted(to_remove) if to_remove else "none")
        return

    # Preserve existing non-Databricks IP rules, replace Databricks ones
    # Strategy: Add all Databricks CIDRs, keep any manually-added rules
    existing_non_db_rules = []
    if current_rules.ip_rules:
        # Keep rules that are NOT in the old Databricks IP set
        old_cached = load_cached_ips() or []
        old_set = set(old_cached)
        for rule in current_rules.ip_rules:
            if rule.ip_address_or_range not in old_set:
                existing_non_db_rules.append(rule)

    # Build new rule list: existing non-DB rules + fresh Databricks CIDRs
    new_ip_rules = existing_non_db_rules + [
        IPRule(ip_address_or_range=cidr, action="Allow") for cidr in cidrs
    ]

    current_rules.ip_rules = new_ip_rules

    storage_client.storage_accounts.update(
        resource_group,
        storage_account,
        {"network_rule_set": current_rules},
    )
    logger.info(
        "Storage account firewall updated: %d total IP rules (%d Databricks + %d other)",
        len(new_ip_rules),
        len(cidrs),
        len(existing_non_db_rules),
    )


# ---------------------------------------------------------------------------
# Notification (optional - extend as needed)
# ---------------------------------------------------------------------------


def send_notification(added: list[str], removed: list[str], region: str) -> None:
    """
    Send a notification when IPs change. Extend this with your preferred
    notification method (email, Slack webhook, Azure Monitor alert, etc.).
    """
    if not added and not removed:
        logger.info("No IP changes detected - no notification sent.")
        return

    message = (
        f"Databricks Serverless Egress IP Update ({region})\n"
        f"  Added:   {len(added)} CIDRs - {', '.join(added[:5])}{'...' if len(added) > 5 else ''}\n"
        f"  Removed: {len(removed)} CIDRs - {', '.join(removed[:5])}{'...' if len(removed) > 5 else ''}\n"
    )
    logger.info("NOTIFICATION: %s", message)

    # Example: Slack webhook
    slack_webhook = os.environ.get("SLACK_WEBHOOK_URL")
    if slack_webhook:
        requests.post(
            slack_webhook,
            json={"text": message},
            timeout=10,
        )
        logger.info("Slack notification sent.")

    # Example: Azure Monitor / Log Analytics
    # Implement as needed for your monitoring stack


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser(
        description="Sync Databricks Serverless Egress IPs with Azure firewall rules",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Dry run for East US region
  python sync_firewall_rules.py --region eastus --resource-group myRG --dry-run

  # Update NSG
  python sync_firewall_rules.py --region eastus --resource-group myRG \\
      --nsg-name myNSG --rule-name AllowDatabricksServerless --priority 200

  # Update storage account firewall
  python sync_firewall_rules.py --region eastus --resource-group myRG \\
      --storage-account myStorage

  # Both NSG and storage
  python sync_firewall_rules.py --region eastus --resource-group myRG \\
      --nsg-name myNSG --storage-account myStorage
        """,
    )

    parser.add_argument(
        "--region",
        required=True,
        help="Azure region (e.g., eastus, westeurope, uksouth)",
    )
    parser.add_argument(
        "--subscription-id",
        default=os.environ.get("AZURE_SUBSCRIPTION_ID"),
        help="Azure subscription ID (or set AZURE_SUBSCRIPTION_ID env var)",
    )
    parser.add_argument(
        "--resource-group",
        required=True,
        help="Azure resource group containing the NSG/storage account",
    )
    parser.add_argument(
        "--nsg-name",
        help="Name of the NSG to update (omit to skip NSG update)",
    )
    parser.add_argument(
        "--rule-name",
        default="AllowDatabricksServerlessEgress",
        help="NSG rule name (default: AllowDatabricksServerlessEgress)",
    )
    parser.add_argument(
        "--priority",
        type=int,
        default=200,
        help="NSG rule priority (default: 200)",
    )
    parser.add_argument(
        "--storage-account",
        help="Storage account to update firewall rules (omit to skip)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would change without making modifications",
    )
    parser.add_argument(
        "--endpoint",
        default=IP_RANGES_ENDPOINT,
        help="Override the IP ranges JSON endpoint URL",
    )
    parser.add_argument(
        "--all-regions",
        action="store_true",
        help="Include egress IPs from ALL Azure regions (not just the specified one)",
    )
    parser.add_argument(
        "--output-json",
        help="Write the fetched CIDRs to a JSON file",
    )

    args = parser.parse_args()

    if not args.subscription_id and (args.nsg_name or args.storage_account):
        parser.error(
            "--subscription-id is required when updating NSG or storage account"
        )

    # 1. Fetch latest IP ranges
    try:
        ip_ranges = fetch_ip_ranges(args.endpoint)
    except requests.RequestException as e:
        logger.error("Failed to fetch IP ranges: %s", e)
        sys.exit(1)

    # 2. Extract Azure outbound CIDRs for the target region
    region_filter = None if args.all_regions else args.region
    cidrs = extract_egress_ips(ip_ranges, platform="azure", region=region_filter)

    if not cidrs:
        logger.warning(
            "No outbound CIDRs found for azure/%s. Check region name and endpoint.",
            args.region,
        )
        logger.info(
            "Available azure regions in JSON: %s",
            sorted(
                set(
                    p["region"]
                    for p in ip_ranges.get("prefixes", [])
                    if p.get("platform") == "azure"
                )
            ),
        )
        sys.exit(1)

    logger.info("Egress CIDRs for azure/%s:", args.region)
    for cidr in cidrs:
        logger.info("  %s", cidr)

    # 3. Detect changes from last run
    old_cidrs = load_cached_ips()
    added, removed = compute_diff(old_cidrs, cidrs)

    if old_cidrs is not None:
        if not added and not removed:
            logger.info("No changes detected since last run.")
        else:
            logger.info("Changes detected: +%d added, -%d removed", len(added), len(removed))
            if added:
                logger.info("  Added: %s", added)
            if removed:
                logger.info("  Removed: %s", removed)

    # 4. Optionally write to JSON file
    if args.output_json:
        output = {
            "region": args.region,
            "platform": "azure",
            "direction": "outbound",
            "cidrs": cidrs,
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "source_timestamp": ip_ranges.get("timestampSeconds"),
            "added_since_last": added,
            "removed_since_last": removed,
        }
        Path(args.output_json).write_text(json.dumps(output, indent=2))
        logger.info("Wrote CIDRs to %s", args.output_json)

    # 5. Update Azure NSG if specified
    if args.nsg_name:
        update_nsg_rules(
            subscription_id=args.subscription_id,
            resource_group=args.resource_group,
            nsg_name=args.nsg_name,
            rule_name=args.rule_name,
            cidrs=cidrs,
            priority=args.priority,
            dry_run=args.dry_run,
        )

    # 6. Update storage account firewall if specified
    if args.storage_account:
        update_storage_firewall(
            subscription_id=args.subscription_id,
            resource_group=args.resource_group,
            storage_account=args.storage_account,
            cidrs=cidrs,
            dry_run=args.dry_run,
        )

    # 7. Send notification if IPs changed
    if added or removed:
        send_notification(added, removed, args.region)

    # 8. Cache current IPs for next run
    if not args.dry_run:
        save_cached_ips(cidrs, args.region)
        logger.info("Cached current IPs for change detection on next run.")

    logger.info("Done.")


if __name__ == "__main__":
    main()
