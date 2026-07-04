"""
provider.py — CROO CAP provider for Evo Scanner (dependency risk agent).

Thin adapter: all real work happens in risk_core.scan().
This file only translates the CAP order lifecycle into calls to that
pure function.

Lifecycle:
  NEGOTIATION_CREATED  -> get_negotiation, accept_negotiation  (cache requirements)
  ORDER_PAID           -> risk_core.scan(requirements), deliver_order (TEXT/JSON)
  ORDER_COMPLETED      -> log settlement

Run:
  export CROO_API_URL="https://api.croo.network"
  export CROO_WS_URL="wss://api.croo.network/ws"
  export CROO_SDK_KEY="croo_sk_..."
  python provider.py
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

from risk_core import scan

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("evo.scanner")

# Suppress croo SDK logs — the WebSocket URL embeds the SDK key as ?key=croo_sk_...
# so we never let it reach stdout (important before screen-recording the demo).
logging.getLogger("croo").setLevel(logging.WARNING)

# order_id -> raw requirements JSON string, cached at accept-time.
# If provider restarts between accept and pay, we fall back to get_order/get_negotiation.
_PENDING: dict[str, str] = {}


def _require_env() -> tuple[str, str, str]:
    api_url = os.environ.get("CROO_API_URL", "").strip()
    ws_url  = os.environ.get("CROO_WS_URL", "").strip()
    sdk_key = (
        os.environ.get("CROO_SDK_KEY", "").strip()
        or os.environ.get("CROO_API_KEY", "").strip()
    )
    missing = [
        name
        for name, val in (
            ("CROO_API_URL", api_url),
            ("CROO_WS_URL",  ws_url),
            ("CROO_SDK_KEY", sdk_key),
        )
        if not val
    ]
    if missing:
        raise SystemExit(
            "Missing required environment variable(s): " + ", ".join(missing) + "\n"
            "Copy .env.example to .env and fill in your values."
        )
    return api_url, ws_url, sdk_key


def _safe_repo(raw: str | None) -> str:
    """Extract repo name from a requirements JSON string for logging."""
    try:
        return json.loads(raw or "{}").get("repo", "?")
    except Exception:
        return "?"


async def main() -> None:
    api_url, ws_url, sdk_key = _require_env()
    github_token = os.environ.get("GITHUB_TOKEN", "").strip() or None

    client = AgentClient(
        Config(
            base_url=api_url,
            ws_url=ws_url,
            rpc_url=os.environ.get("BASE_RPC_URL", ""),  # defaults to Base mainnet
        ),
        sdk_key,
    )

    stream = await client.connect_websocket()
    log.info("WebSocket connected. Evo Scanner online.")

    # ── 1) Buyer wants service → read their input, accept ──────────────────
    def on_negotiation_created(e: Event) -> None:
        async def _handle() -> None:
            try:
                neg      = await client.get_negotiation(e.negotiation_id)
                repo_log = _safe_repo(neg.requirements)
                log.info("Negotiation %s — repo=%s", e.negotiation_id, repo_log)

                result   = await client.accept_negotiation(e.negotiation_id)
                order_id = result.order.order_id

                # Cache buyer's requirements so ORDER_PAID handler can use them
                # even if restart occurs between accept and pay.
                _PENDING[order_id] = neg.requirements or "{}"
                log.info("Accepted → order %s", order_id)
            except Exception as err:
                log.error("Accept error (negotiation %s): %s", e.negotiation_id, err)

        asyncio.create_task(_handle())

    stream.on(EventType.NEGOTIATION_CREATED, on_negotiation_created)

    # ── 2) Escrow funded → run the scan, deliver result ────────────────────
    def on_order_paid(e: Event) -> None:
        async def _handle() -> None:
            raw_req = _PENDING.pop(e.order_id, None)

            # Fallback if we restarted between accept and pay
            if raw_req is None:
                try:
                    order = await client.get_order(e.order_id)
                    neg   = await client.get_negotiation(order.negotiation_id)
                    raw_req = neg.requirements or "{}"
                    log.info("Recovered requirements from API for order %s", e.order_id)
                except Exception as err:
                    log.error("Could not recover requirements for order %s: %s", e.order_id, err)
                    raw_req = "{}"

            try:
                requirements = json.loads(raw_req)
            except json.JSONDecodeError:
                requirements = {}

            log.info("Order %s paid — scanning repo=%s ...",
                     e.order_id, requirements.get("repo", "?"))

            result = scan(requirements, github_token=github_token)

            try:
                await client.deliver_order(
                    e.order_id,
                    DeliverOrderRequest(
                        deliverable_type=DeliverableType.TEXT,
                        deliverable_text=json.dumps(result, separators=(",", ":")),
                    ),
                )
                log.info(
                    "Order %s delivered — risk=%s score=%s vulns=%s",
                    e.order_id,
                    result.get("risk_level", "error"),
                    result.get("risk_score", "n/a"),
                    len(result.get("vulnerabilities", [])),
                )
            except Exception as err:
                log.error("Deliver error for order %s: %s", e.order_id, err)

        asyncio.create_task(_handle())

    stream.on(EventType.ORDER_PAID, on_order_paid)

    # ── 3) Settlement cleared + on-chain reputation updated ────────────────
    def on_order_completed(e: Event) -> None:
        log.info("Order %s completed — settled on-chain, reputation updated.", e.order_id)

    stream.on(EventType.ORDER_COMPLETED, on_order_completed)

    # Keep alive until Ctrl-C / SIGTERM
    stop = asyncio.Event()
    loop = asyncio.get_event_loop()
    try:
        loop.add_signal_handler(signal.SIGINT,  stop.set)
        loop.add_signal_handler(signal.SIGTERM, stop.set)
    except NotImplementedError:
        pass  # Windows: signal handlers not available in asyncio event loop

    await stop.wait()
    await stream.close()
    await client.close()
    log.info("Shut down cleanly.")


if __name__ == "__main__":
    asyncio.run(main())
