"""
buyer.py — CROO CAP requester for the Evo Scanner agent.

HTTP-only (no WebSocket) — uses polling so it can run alongside provider.py
without a "duplicate SDK-Key" WebSocket conflict.

Drives a single order: negotiate → wait for accept → pay → wait for
completion → print the delivered risk report.

Usage:
  export CROO_API_URL="https://api.croo.network"
  export CROO_SDK_KEY="croo_sk_your_requester_key_here"
  export EVO_SERVICE_ID="<service-id from CROO Agent Store dashboard>"
  python buyer.py owner/repo [manifest]

Examples:
  python buyer.py psf/requests
  python buyer.py expressjs/express package.json
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys

from dotenv import load_dotenv
load_dotenv()

from croo import (
    AgentClient,
    Config,
    DeliverableType,
    ListOptions,
    NegotiateOrderRequest,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("evo.buyer")
logging.getLogger("croo").setLevel(logging.WARNING)

POLL_SECS    = 3
MAX_WAIT_SEC = 300   # 5 minutes


def _require_env() -> tuple[str, str, str]:
    api_url    = os.environ.get("CROO_API_URL", "").strip()
    sdk_key    = (
        os.environ.get("CROO_REQUESTER_SDK_KEY", "").strip()
        or os.environ.get("CROO_API_KEY", "").strip()
    )
    service_id = os.environ.get("EVO_SERVICE_ID", "").strip()
    missing = [
        name
        for name, val in (
            ("CROO_API_URL",              api_url),
            ("CROO_REQUESTER_SDK_KEY",    sdk_key),
            ("EVO_SERVICE_ID",            service_id),
        )
        if not val
    ]
    if missing:
        raise SystemExit(
            "Missing required environment variable(s): " + ", ".join(missing)
        )
    return api_url, sdk_key, service_id


async def _wait_for_accept(client: AgentClient, negotiation_id: str) -> str:
    """Poll until the provider accepts; return the resulting order_id."""
    waited = 0
    while waited < MAX_WAIT_SEC:
        neg    = await client.get_negotiation(negotiation_id)
        status = (neg.status or "").lower()
        log.info("Negotiation %s — status=%s", negotiation_id, status)
        if status == "accepted":
            # Find the order linked to this negotiation
            orders = await client.list_orders(ListOptions(role="buyer"))
            for o in orders:
                if o.negotiation_id == negotiation_id:
                    return o.order_id
            # Order may lag slightly behind; keep polling
        elif status in ("rejected", "expired"):
            raise SystemExit(
                f"Negotiation {status}: {getattr(neg, 'reject_reason', '')}"
            )
        await asyncio.sleep(POLL_SECS)
        waited += POLL_SECS
    raise SystemExit("Timed out waiting for provider to accept the negotiation.")


async def _wait_for_status(client: AgentClient, order_id: str, targets: set[str]) -> str:
    """Poll until order status is one of targets; return that status."""
    waited = 0
    while waited < MAX_WAIT_SEC:
        order  = await client.get_order(order_id)
        status = (order.status or "").lower()
        log.info("Order %s — status=%s", order_id, status)
        if status in targets:
            return status
        if status in ("rejected", "expired", "pay_failed", "deliver_failed", "create_failed"):
            raise SystemExit(
                f"Order ended with status={status}: {getattr(order, 'reject_reason', '')}"
            )
        await asyncio.sleep(POLL_SECS)
        waited += POLL_SECS
    raise SystemExit(f"Timed out waiting for order {order_id} to reach {targets}.")


async def main() -> None:
    api_url, sdk_key, service_id = _require_env()

    # Parse CLI args
    repo     = sys.argv[1].strip() if len(sys.argv) > 1 else "psf/requests"
    manifest = sys.argv[2].strip() if len(sys.argv) > 2 else "auto"
    requirements_str = json.dumps({"repo": repo, "manifest": manifest})

    # HTTP-only client (ws_url left empty)
    client = AgentClient(
        Config(base_url=api_url, ws_url="", rpc_url=""),
        sdk_key,
    )

    try:
        log.info("Placing order on service %s — repo=%s ...", service_id, repo)
        neg = await client.negotiate_order(
            NegotiateOrderRequest(
                service_id=service_id,
                requirements=requirements_str,
            )
        )
        log.info("Negotiation created: %s (status=%s)", neg.negotiation_id, neg.status)

        # 1. Wait for provider to accept
        order_id = await _wait_for_accept(client, neg.negotiation_id)
        log.info("Order created: %s", order_id)

        # 2. Pay once the order is in "created" state
        status = await _wait_for_status(client, order_id, {"created", "paid", "completed"})
        if status == "created":
            log.info("Paying order %s ...", order_id)
            pay_result = await client.pay_order(order_id)
            log.info("Paid. status=%s tx=%s", pay_result.order.status, pay_result.tx_hash)

        # 3. Wait for completion
        await _wait_for_status(client, order_id, {"completed"})

        # 4. Fetch and print the delivery
        delivery = await client.get_delivery(order_id)
        body = (
            delivery.deliverable_text
            if delivery.deliverable_type == DeliverableType.TEXT
            else delivery.deliverable_schema
        )
        report = json.loads(body) if body else {}

        print("\n" + "─" * 60)
        print("  EVO — DEPENDENCY RISK REPORT")
        print("─" * 60)
        print(json.dumps(report, indent=2))
        print("─" * 60)

    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
