"""
remediation_provider.py — CROO CAP provider for Evo Advisor (remediation agent).

A second, independent CROO agent. Takes a dependency scan result (from
Evo Scanner) and returns structured
fix recommendations — upgrade paths, license alternatives, priorities.

This creates genuine A2A composability:
  Buyer → Evo Scanner → (buyer passes result to) → Evo Advisor
  OR: any orchestrator can hire both services and combine the results.

Input (order requirements):
  Option A — pass a full scan result:
    {"scan": <risk_core.scan() output dict>}
  Option B — pass repo directly (we scan + advise in one call):
    {"repo": "owner/repo", "manifest": "auto"}

Output (delivered as TEXT/JSON):
  {
    "repo":           str,
    "risk_level":     str,
    "upgrades":       [...],
    "license_advice": [...],
    "summary":        str,
  }

Run:
  export CROO_API_URL="https://api.croo.network"
  export CROO_WS_URL="wss://api.croo.network/ws"
  export CROO_REMEDIATION_SDK_KEY="croo_sk_..."
  python remediation_provider.py
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal

from dotenv import load_dotenv
load_dotenv()

from croo import (
    AgentClient,
    Config,
    DeliverableType,
    DeliverOrderRequest,
    Event,
    EventType,
)

from remediation_core import advise
from risk_core import scan as dep_scan

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("evo.advisor")
logging.getLogger("croo").setLevel(logging.WARNING)

_PENDING: dict[str, str] = {}


def _require_env() -> tuple[str, str, str]:
    api_url = os.environ.get("CROO_API_URL", "").strip()
    ws_url  = os.environ.get("CROO_WS_URL", "").strip()
    sdk_key = (
        os.environ.get("CROO_REMEDIATION_SDK_KEY", "").strip()
        or os.environ.get("CROO_SDK_KEY", "").strip()
        or os.environ.get("CROO_API_KEY", "").strip()
    )
    missing = [
        name
        for name, val in (
            ("CROO_API_URL",               api_url),
            ("CROO_WS_URL",                ws_url),
            ("CROO_REMEDIATION_SDK_KEY",   sdk_key),
        )
        if not val
    ]
    if missing:
        raise SystemExit(
            "Missing required environment variable(s): " + ", ".join(missing) + "\n"
            "Set CROO_REMEDIATION_SDK_KEY to your remediation agent's SDK key."
        )
    return api_url, ws_url, sdk_key


def _handle_requirements(raw: dict, github_token: str | None) -> dict:
    """
    Dispatch: if the buyer passed a scan result, advise directly.
    If they passed a repo, scan first then advise.
    """
    if "scan" in raw:
        # Option A: buyer already has a scan result
        return advise(raw)

    if "repo" in raw:
        # Option B: scan + advise in one call
        log.info("No scan provided — running scan first for repo=%s", raw.get("repo"))
        scan_result = dep_scan(raw, github_token=github_token)
        if "error" in scan_result:
            return scan_result
        return advise(scan_result)

    return {
        "error":   "missing_input",
        "message": (
            "Send either {\"scan\": <scan_result>} or {\"repo\": \"owner/repo\"}. "
            "The scan result is the output of the Evo Scanner service."
        ),
    }


async def main() -> None:
    api_url, ws_url, sdk_key = _require_env()
    github_token = os.environ.get("GITHUB_TOKEN", "").strip() or None

    client = AgentClient(
        Config(
            base_url=api_url,
            ws_url=ws_url,
            rpc_url=os.environ.get("BASE_RPC_URL", ""),
        ),
        sdk_key,
    )

    stream = await client.connect_websocket()
    log.info("WebSocket connected. Evo Advisor online.")

    def on_negotiation_created(e: Event) -> None:
        async def _handle() -> None:
            try:
                neg    = await client.get_negotiation(e.negotiation_id)
                result = await client.accept_negotiation(e.negotiation_id)
                _PENDING[result.order.order_id] = neg.requirements or "{}"
                log.info("Accepted negotiation %s → order %s",
                         e.negotiation_id, result.order.order_id)
            except Exception as err:
                log.error("Accept error (negotiation %s): %s", e.negotiation_id, err)

        asyncio.create_task(_handle())

    stream.on(EventType.NEGOTIATION_CREATED, on_negotiation_created)

    def on_order_paid(e: Event) -> None:
        async def _handle() -> None:
            raw_req = _PENDING.pop(e.order_id, None)

            # Fallback recovery if provider restarted
            if raw_req is None:
                try:
                    order = await client.get_order(e.order_id)
                    neg   = await client.get_negotiation(order.negotiation_id)
                    raw_req = neg.requirements or "{}"
                except Exception as err:
                    log.error("Could not recover requirements for order %s: %s", e.order_id, err)
                    raw_req = "{}"

            try:
                requirements = json.loads(raw_req)
            except json.JSONDecodeError:
                requirements = {}

            log.info("Order %s paid — generating remediation advice ...", e.order_id)
            result = _handle_requirements(requirements, github_token)

            try:
                await client.deliver_order(
                    e.order_id,
                    DeliverOrderRequest(
                        deliverable_type=DeliverableType.TEXT,
                        deliverable_text=json.dumps(result, separators=(",", ":")),
                    ),
                )
                log.info(
                    "Order %s delivered — upgrades=%s license_issues=%s",
                    e.order_id,
                    len(result.get("upgrades", [])),
                    len(result.get("license_advice", [])),
                )
            except Exception as err:
                log.error("Deliver error for order %s: %s", e.order_id, err)

        asyncio.create_task(_handle())

    stream.on(EventType.ORDER_PAID, on_order_paid)

    def on_order_completed(e: Event) -> None:
        log.info("Order %s completed — settled on-chain.", e.order_id)

    stream.on(EventType.ORDER_COMPLETED, on_order_completed)

    stop = asyncio.Event()
    loop = asyncio.get_event_loop()
    try:
        loop.add_signal_handler(signal.SIGINT,  stop.set)
        loop.add_signal_handler(signal.SIGTERM, stop.set)
    except NotImplementedError:
        pass

    await stop.wait()
    await stream.close()
    await client.close()
    log.info("Shut down cleanly.")


if __name__ == "__main__":
    asyncio.run(main())
