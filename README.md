# SDN-IOTA — Blockchain-Secured Software-Defined Networking

A research prototype that enforces SDN security policies using smart contracts deployed on the **IOTA EVM testnet**. Access control decisions, certificate validation, and DDoS attack reports are all anchored to an immutable on-chain source of truth.

---

## Architecture

```
┌──────────────────────────────────────────────────────────┐
│  Mininet (network.py)  — emulated 2-switch / 4-host SDN  │
└────────────────┬─────────────────────────────────────────┘
                 │ OpenFlow 1.3
┌────────────────▼─────────────────────────────────────────┐
│  Ryu controller (controller.py)                           │
│  • MAC learning & flow installation                       │
│  • DDoS detection (sliding-window rate limiter)           │
│  • Reports attacks → blockchain service                   │
└────────────────┬─────────────────────────────────────────┘
                 │ HTTP  (X-API-Key protected writes)
┌────────────────▼─────────────────────────────────────────┐
│  Flask blockchain service (iota_evm_service.py)  :5000    │
│  • /check_access, /check_certificate, /check_all          │
│  • /security/report_attack  (auth required)               │
│  • /security/events  (SQLite-backed)                      │
└────────────────┬─────────────────────────────────────────┘
                 │ Web3 / JSON-RPC
┌────────────────▼─────────────────────────────────────────┐
│  IOTA EVM Testnet                                         │
│  ├─ Authority.sol       — certificate PKI                 │
│  ├─ AccessControl.sol   — controller ↔ switch ACL         │
│  └─ Attacks.sol         — on-chain DoS / replay detection │
└──────────────────────────────────────────────────────────┘
```

---

## Smart Contracts

| Contract | Address (testnet) | Purpose |
|---|---|---|
| `Authority` | `0x9839F5C5fd4677B16Ec5fD18a2415a3d954a9d99` | Issues and revokes X.509-like certificates for ISP entities |
| `AccessControl` | `0xAdA419C17b1278581FaDC4560CA0DD80440C0d4C` | Access matrix — which controllers may manage which switches |
| `SecurityMonitor` | `0x9F1bf054CaC6176c13B505326e13E6d7663A7b54` | Records security actions on-chain with replay and DoS protection |

Source files are in `contracts/`. Compiled ABIs are in `abi/`.

> **Note:** The contracts above are deployed on the IOTA EVM **testnet**. If you modify and redeploy them, update `config.yml` with the new addresses.

---

## Prerequisites

| Requirement | Notes |
|---|---|
| Python 3.10+ | |
| Ryu 4.34 | SDN framework — Linux only |
| Mininet | Network emulation — Linux only |
| Web3.py | Installed via `requirements.txt` |

```bash
pip install -r requirements.txt
```

---

## Configuration

All settings live in `config.yml`:

```yaml
api_key: "change-me-before-deploy"   # shared secret for /security/report_attack

blockchain:
  iota_evm_url: "https://json-rpc.evm.testnet.iotaledger.net/"
  contract_address: "0x..."           # AccessControl
  authority_contract_address: "0x..." # Authority
  SecurityMonitor_address: "0x..."    # SecurityMonitor

network:
  sdn_authority: "0x..."   # ISP owner MetaMask address
  controller:   "0x..."
  switch1:      "0x..."
  switch2:      "0x..."

security:
  ddos:
    enabled: true
    packet_in_threshold: 100   # max packet-in events per window
    window_seconds: 10
    block_seconds: 60
    report_to_service: true
    report_cooldown_seconds: 30
```

### Environment variables

| Variable | Purpose |
|---|---|
| `IOTA_EVM_OWNER_PRIVATE_KEY` | Signs on-chain `performAction` transactions. Must correspond to an address authorised in `SecurityMonitor`. If unset, blockchain recording is skipped (attacks are still logged locally). |
| `API_KEY` | Overrides `api_key` from `config.yml` for the blockchain service. |

---

## Running

### 1 — Start the blockchain service

```bash
python iota_evm_service.py
```

The service starts on `http://0.0.0.0:5000`. Check connectivity:

```bash
curl http://localhost:5000/health
```

### 2 — Start the Ryu controller (Linux)

```bash
ryu-manager controller.py ryu.app.ofctl_rest
```

The `ofctl_rest` app exposes Ryu's statistics REST API on port 8080, which the dashboard uses for live network monitoring.

The controller connects to Mininet switches on port 6633.

### 3 — Start the Mininet topology (Linux, separate terminal)

```bash
sudo mn --custom network.py --topo twoSwitchTopo --controller remote,ip=127.0.0.1,port=6633
```

---

## REST API

### Public endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/health` | Blockchain connectivity check |
| `GET` | `/check_certificate/<address>` | Check if an address holds a valid certificate |
| `GET` | `/check_access/<source>/<target>` | Check ACL entry between two addresses |
| `GET` | `/check_all` | Run all checks for configured network addresses |
| `GET` | `/security/events?limit=50` | Retrieve stored security events |

### Authenticated endpoints

These require the `X-API-Key` header:

| Method | Path | Description |
|---|---|---|
| `POST` | `/security/report_attack` | Report a DDoS or anomaly event |

**Example:**

```bash
curl -X POST http://localhost:5000/security/report_attack \
  -H "Content-Type: application/json" \
  -H "X-API-Key: change-me-before-deploy" \
  -d '{
    "source_mac": "aa:bb:cc:dd:ee:ff",
    "source_ip": "10.0.1.10",
    "datapath_id": 1,
    "in_port": 2,
    "reason": "rate_limit_exceeded",
    "packet_count": 120,
    "window_seconds": 10,
    "block_seconds": 60
  }'
```

---

## Security event persistence

Events are written to `security_events.db` (SQLite) and survive service restarts. The in-memory `deque` is still used for low-latency reads of the most recent 500 events; the database is the authoritative store.

---

## Project layout

```
.
├── config.yml                  # Central configuration
├── requirements.txt
├── controller.py               # Ryu SDN controller
├── network.py                  # Mininet topology (2 switches, 1 router, 4 hosts)
├── iota_evm_client.py          # Web3 wrapper around the three contracts
├── iota_evm_service.py         # Flask REST API (blockchain ↔ SDN bridge)
├── contracts/
│   ├── Authority.sol
│   ├── AccessControl.sol
│   └── Attacks.sol             # SecurityMonitor contract
└── abi/
    ├── Authority.json
    ├── AccessControl.json
    └── SecurityMonitor.json
```

---

## Known limitations

- **Testnet only** — contracts are on IOTA EVM testnet; gas is free but the network may be unstable.
- **No build toolchain** — contract redeployment requires a separate Hardhat or Foundry setup.
- **Controller is Linux-only** — Ryu and Mininet do not run on Windows; use a Linux VM or WSL2.
- **On-chain rate limits** — `SecurityMonitor` enforces a hard cap of 10 `performAction` calls per 60-second cooldown per device. High-frequency attack reporting will hit this limit.
