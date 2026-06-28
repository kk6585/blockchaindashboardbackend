from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse, unquote
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from datetime import datetime, timezone
import json
import os
import sys
import uuid


ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data"

AUDIENCES = {
    "compliance": "Compliance Officer",
    "rm": "Relationship Manager",
    "auditor": "External Auditor",
    "fca": "FCA Examiner",
}

DOMAIN_MODEL = {
    "entities": [
        "Client",
        "Wallet",
        "SmartContract",
        "BlockchainTransaction",
        "RiskRule",
        "Investigation",
        "Narrative",
        "Report",
    ],
    "flow": [
        "Load decoded blockchain JSON",
        "Map wallet addresses to client records",
        "Decode contract function semantics",
        "Apply deterministic anomaly rules",
        "Calculate explainable risk score",
        "Generate audience-specific intelligence",
        "Store investigation evidence and decision trail",
    ],
}

KNOWN_METHOD_SIGNATURES = {
    "0xa91fd2be": {
        "functionName": "depositToPassbook",
        "decodedName": "depositToPassbook(account,uint256)",
        "category": "Deposit",
    },
    "0x2e1a7d4d": {
        "functionName": "withdrawFromPassbook",
        "decodedName": "withdrawFromPassbook(account,uint256)",
        "category": "Withdrawal",
    },
    "0xa9059cbb": {
        "functionName": "transfer",
        "decodedName": "transfer(address,uint256)",
        "category": "Transfer",
    },
    "0x095ea7b3": {
        "functionName": "approve",
        "decodedName": "approve(address,uint256)",
        "category": "Approval",
    },
}


def load_env_file():
    env_path = ROOT / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        clean = line.strip()
        if clean and not clean.startswith("#") and "=" in clean:
            key, value = clean.split("=", 1)
            os.environ.setdefault(key.strip().lstrip("\ufeff"), value.strip())


def read_json(name, default):
    path = DATA_DIR / name
    if not path.exists():
        return default
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def write_json(name, payload):
    DATA_DIR.mkdir(exist_ok=True)
    with (DATA_DIR / name).open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def parse_body(handler):
    length = int(handler.headers.get("Content-Length", "0"))
    if not length:
        return {}
    raw = handler.rfile.read(length).decode("utf-8")
    return json.loads(raw)


def json_response(handler, payload, status=200):
    body = json.dumps(payload, indent=2).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
    handler.send_header("Access-Control-Allow-Headers", "Content-Type")
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def bytes_response(handler, body, content_type, status=200):
    handler.send_response(status)
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def parse_timestamp(value):
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    return datetime.fromisoformat(value)


def parse_date_filter(value, end=False):
    if not value:
        return None
    if "T" in value:
        return parse_timestamp(value)
    suffix = "T23:59:59+00:00" if end else "T00:00:00+00:00"
    return parse_timestamp(value + suffix)


def clients():
    return read_json("clients.json", [])


def transactions():
    return read_json("transactions.json", [])


def contracts():
    return read_json("contracts.json", [])


def rules():
    return read_json("risk_rules.json", [])


def investigations():
    return read_json("investigations.json", [])


def all_wallets():
    wallets = []
    for client in clients():
        for wallet in client.get("wallets", []):
            wallets.append({**wallet, "clientId": client["id"], "clientName": client["name"], "client": client})
    return wallets


def wallet_profile(address):
    if not address:
        return unknown_wallet(address)
    clean = address.lower()
    for wallet in all_wallets():
        if wallet.get("address", "").lower() == clean:
            return wallet
    return unknown_wallet(address)


def unknown_wallet(address):
    return {
        "address": address or "unknown",
        "blockchain": "Unknown",
        "owner": "Unknown wallet",
        "walletType": "Unknown",
        "riskRating": "High",
        "status": "Unmapped",
        "clientId": None,
        "clientName": "Unknown wallet",
        "client": {
            "id": None,
            "name": "Unknown wallet",
            "kycStatus": "Unknown",
            "expectedBehavior": "No registered expected behaviour",
            "country": "Unknown",
            "riskProfile": "High",
            "businessType": "Unknown",
        },
    }


def contract_profile(address_or_name):
    clean = str(address_or_name or "").lower()
    for contract in contracts():
        if clean in [contract.get("address", "").lower(), contract.get("name", "").lower()]:
            return contract
    return {
        "address": address_or_name or "unknown",
        "name": address_or_name or "Unknown contract",
        "contractType": "Unknown",
        "version": "Unknown",
        "functions": {},
    }


def function_semantics(tx):
    contract = contract_profile(tx.get("contractAddress") or tx.get("contract"))
    method = tx.get("functionName") or tx.get("method") or "unknown"
    method_key = method.lower()
    for name, meaning in contract.get("functions", {}).items():
        if name.lower() == method_key or name.lower() in method_key:
            return {"function": name, **meaning}
    generic = {
        "deposit": ("Deposit", "Client funded a blockchain passbook balance."),
        "withdraw": ("Withdrawal", "Client withdrew funds from a blockchain passbook balance."),
        "transfer": ("Transfer", "Value moved between wallets."),
        "approve": ("Approval", "Wallet granted spending permission to another address."),
        "mint": ("Mint", "New token supply was created."),
        "burn": ("Burn", "Token supply was destroyed."),
        "swap": ("Swap", "Assets were exchanged through a smart contract."),
    }
    for key, (category, business_meaning) in generic.items():
        if key in method_key:
            return {"category": category, "businessMeaning": business_meaning}
    return {"category": "Contract Call", "businessMeaning": "Smart contract function was executed."}


def decode_method_signature(payload):
    method_signature = payload.get("methodSignature", "")
    raw_input = payload.get("input", "") or payload.get("rawInput", "")
    selector = (method_signature or raw_input[:10] or "").lower()
    known = KNOWN_METHOD_SIGNATURES.get(selector)
    if known:
        return {
            "methodSignature": selector,
            "functionName": known["functionName"],
            "decodedName": known["decodedName"],
            "decodeStatus": "known-selector",
        }
    return {
        "methodSignature": selector,
        "functionName": payload.get("functionName") or payload.get("method", "unknown"),
        "decodedName": payload.get("functionName") or payload.get("method", "unknown"),
        "decodeStatus": "pre-decoded-json" if payload.get("functionName") or payload.get("method") else "unknown-selector",
    }


def normalize_transaction(payload):
    tx_hash = payload.get("transactionHash") or payload.get("hash") or payload.get("txHash")
    tx_id = payload.get("id") or (f"TX-{tx_hash[-8:]}" if tx_hash else f"TX-{uuid.uuid4().hex[:8].upper()}")
    amount = payload.get("amount", payload.get("value", 0))
    decoded_method = decode_method_signature(payload)
    return {
        "id": tx_id,
        "transactionHash": tx_hash or tx_id,
        "blockNumber": payload.get("blockNumber"),
        "timestamp": payload.get("timestamp") or now_iso(),
        "chain": payload.get("chain", "Ethereum"),
        "gasUsed": payload.get("gasUsed", 0),
        "gasPrice": payload.get("gasPrice", 0),
        "status": payload.get("status", "Decoded"),
        "fromWallet": payload.get("fromWallet") or payload.get("wallet") or payload.get("from"),
        "toWallet": payload.get("toWallet") or payload.get("counterparty") or payload.get("to"),
        "contractAddress": payload.get("contractAddress") or payload.get("contract"),
        "contract": payload.get("contract") or payload.get("contractAddress"),
        "functionName": payload.get("functionName") or payload.get("method") or decoded_method["functionName"],
        "methodSignature": decoded_method["methodSignature"],
        "decodedMethod": decoded_method,
        "rawInput": payload.get("rawInput") or payload.get("input", ""),
        "token": payload.get("token", payload.get("currency", "GBP")),
        "amount": amount,
        "value": payload.get("value", amount),
        "fee": payload.get("fee", 0),
        "nonce": payload.get("nonce"),
        "logs": payload.get("logs", []),
        "decodedParameters": payload.get("decodedParameters", {}),
        "eventLogs": payload.get("eventLogs", []),
        "balanceBefore": payload.get("balanceBefore", 0),
        "balanceAfter": payload.get("balanceAfter", 0),
        "scenario": payload.get("scenario", "uploaded"),
        "sequenceId": payload.get("sequenceId"),
        "source": payload.get("source", "decoded-json"),
    }


def rule_applies(rule, tx, all_txs):
    function_name = tx.get("functionName", "").lower()
    condition = rule.get("condition", {})
    rule_type = condition.get("type")
    ts = parse_timestamp(tx["timestamp"])

    if rule_type == "off_hours":
        start = condition.get("startHour", 6)
        end = condition.get("endHour", 20)
        return ts.hour < start or ts.hour > end

    if rule_type == "weekend":
        return ts.weekday() >= 5

    if rule_type == "full_balance_withdrawal":
        threshold = condition.get("minimumPercent", 0.9)
        before = float(tx.get("balanceBefore") or 0)
        after = float(tx.get("balanceAfter") or 0)
        amount = float(tx.get("amount") or 0)
        return "withdraw" in function_name and before > 0 and amount / before >= threshold and after <= before * (1 - threshold)

    if rule_type == "amount_threshold":
        return float(tx.get("amount") or 0) >= float(condition.get("amount", 0))

    if rule_type == "unknown_counterparty":
        address = tx.get("toWallet")
        return str(address or "").startswith("0x") and wallet_profile(address).get("status") == "Unmapped"

    if rule_type == "new_destination":
        address = tx.get("toWallet")
        if not address or not str(address).startswith("0x"):
            return False
        previous = [
            item for item in all_txs
            if item.get("fromWallet") == tx.get("fromWallet") and item.get("toWallet") == address and item.get("id") != tx.get("id")
        ]
        return len(previous) == 0

    if rule_type == "rapid_cycling":
        sequence_id = tx.get("sequenceId")
        if not sequence_id:
            return False
        related = [item for item in all_txs if item.get("sequenceId") == sequence_id]
        if len(related) < 2:
            return False
        related.sort(key=lambda item: item["timestamp"])
        minutes = abs((parse_timestamp(related[-1]["timestamp"]) - parse_timestamp(related[0]["timestamp"])).total_seconds()) / 60
        methods = " ".join(item.get("functionName", "").lower() for item in related)
        return minutes <= condition.get("windowMinutes", 30) and "deposit" in methods and "withdraw" in methods

    if rule_type == "failed_execution":
        return str(tx.get("status", "")).lower() in {"failed", "reverted"}

    return False


def detect_anomalies(tx, all_txs=None):
    all_txs = all_txs or transactions()
    flags = []
    for rule in rules():
        if rule.get("enabled", True) and rule_applies(rule, tx, all_txs):
            flags.append({
                "ruleId": rule["id"],
                "name": rule["name"],
                "severity": rule["severity"],
                "explanation": rule["explanation"],
                "evidence": rule.get("evidence", []),
            })
    if not flags:
        flags.append({
            "ruleId": "NO_FLAGS",
            "name": "No deterministic anomaly",
            "severity": "low",
            "explanation": "No configured anomaly rule was triggered for this transaction.",
            "evidence": ["Rule engine completed without exceptions"],
        })
    return flags


def risk_score(flags):
    weights = {"low": 5, "medium": 25, "high": 45, "critical": 70}
    score = min(100, sum(weights.get(flag["severity"], 0) for flag in flags if flag["severity"] != "low"))
    if score >= 80:
        rating = "critical"
    elif score >= 45:
        rating = "high"
    elif score >= 20:
        rating = "medium"
    else:
        rating = "low"
    return {
        "score": score,
        "rating": rating,
        "drivers": [flag for flag in flags if flag["severity"] != "low"],
        "explainability": "Score is the capped sum of configured rule severity weights.",
}


def narrative_preview(tx, role="compliance"):
    client = tx["client"]["name"]
    action = tx["functionSemantics"]["category"].lower()
    amount = f"{tx['token']} {float(tx.get('amount') or 0):,.2f}"
    top_rules = [flag["ruleId"] for flag in tx["anomalies"] if flag["ruleId"] != "NO_FLAGS"]
    rule_text = ", ".join(top_rules[:3]) if top_rules else "no deterministic anomaly"
    role_note = {
        "compliance": "review decision required",
        "rm": "client context check required",
        "auditor": "retain evidence trail",
        "fca": "evidence control response",
    }.get(role, "review decision required")
    return f"{client} {action} of {amount} on {tx['contractProfile']['name']}; {rule_text}; {role_note}."


def enrich(tx):
    normalized = normalize_transaction(tx)
    from_profile = wallet_profile(normalized.get("fromWallet"))
    to_profile = wallet_profile(normalized.get("toWallet"))
    contract = contract_profile(normalized.get("contractAddress") or normalized.get("contract"))
    semantics = function_semantics(normalized)
    flags = detect_anomalies(normalized, [normalize_transaction(item) for item in transactions()])
    risk = risk_score(flags)
    return {
        **normalized,
        "fromWalletProfile": from_profile,
        "toWalletProfile": to_profile,
        "client": from_profile["client"],
        "contractProfile": contract,
        "functionSemantics": semantics,
        "anomalies": flags,
        "risk": risk,
        "narrativePreview": narrative_preview({
            **normalized,
            "client": from_profile["client"],
            "contractProfile": contract,
            "functionSemantics": semantics,
            "anomalies": flags,
            "risk": risk,
        }),
        "auditTrail": {
            "sourceTransactionHash": normalized["transactionHash"],
            "rulesEvaluated": [rule["id"] for rule in rules() if rule.get("enabled", True)],
            "generatedAt": now_iso(),
        },
    }


def transaction_by_id(tx_id):
    return next((tx for tx in transactions() if tx.get("id") == tx_id or tx.get("transactionHash") == tx_id), None)


def fallback_narrative(tx, role):
    audience = AUDIENCES.get(role, AUDIENCES["compliance"])
    client = tx["client"]["name"]
    semantics = tx["functionSemantics"]["businessMeaning"]
    amount = f"{tx['token']} {float(tx.get('amount') or 0):,.2f}"
    base = (
        f"{client} executed {tx['functionName']} on {tx['contractProfile']['name']} for {amount}. "
        f"{semantics} Risk is {tx['risk']['rating'].upper()} with score {tx['risk']['score']}."
    )
    reasons = " ".join(flag["explanation"] for flag in tx["anomalies"])
    actions = {
        "compliance": "Decision support: review the alert, request source-of-funds context, and record the disposition.",
        "rm": "Client view: compare the transaction with the client's expected behaviour before outreach.",
        "auditor": "Evidence view: retain decoded inputs, rule outputs, and reviewer notes for control testing.",
        "fca": "Regulatory view: evidence that policy controls were applied and exceptions were reviewed promptly.",
    }
    return {
        "audience": audience,
        "summary": base,
        "whyItMatters": reasons,
        "recommendedAction": actions.get(role, actions["compliance"]),
        "traceability": {
            "transactionId": tx["id"],
            "transactionHash": tx["transactionHash"],
            "ruleIds": [flag["ruleId"] for flag in tx["anomalies"]],
        },
    }


def call_llm(tx, role):
    provider = os.environ.get("LLM_PROVIDER", "openai").strip().lower()
    if provider == "gemini":
        return call_gemini(tx, role)
    if provider == "ollama":
        return call_ollama(tx, role)
    return call_openai(tx, role)


def call_openai(tx, role):
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    strict = os.environ.get("STRICT_LLM", "false").lower() == "true"
    if not api_key:
        return {"llmUsed": False, "provider": "fallback", "narrative": fallback_narrative(tx, role)}
    payload = {
        "model": os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
        "messages": [
            {"role": "system", "content": "Write concise blockchain compliance intelligence using only the supplied JSON evidence."},
            {"role": "user", "content": json.dumps({"role": role, "transaction": tx}, indent=2)},
        ],
        "temperature": 0.2,
    }
    request = Request(
        os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1/chat/completions"),
        data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))
        return {"llmUsed": True, "provider": "openai-compatible-chat", "narrative": data["choices"][0]["message"]["content"]}
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        if strict:
            raise RuntimeError(f"LLM request failed with HTTP {exc.code}: {detail}") from exc
        return {
            "llmUsed": False,
            "provider": "fallback-after-llm-error",
            "llmError": f"OpenAI HTTP {exc.code}",
            "llmErrorDetail": detail[:500],
            "narrative": fallback_narrative(tx, role),
        }
    except URLError as exc:
        if strict:
            raise RuntimeError(f"LLM connection failed: {exc.reason}") from exc
        return {
            "llmUsed": False,
            "provider": "fallback-after-llm-error",
            "llmError": "OpenAI connection error",
            "llmErrorDetail": str(exc.reason),
            "narrative": fallback_narrative(tx, role),
        }


def call_gemini(tx, role):
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    strict = os.environ.get("STRICT_LLM", "false").lower() == "true"
    if not api_key:
        return {"llmUsed": False, "provider": "fallback", "narrative": fallback_narrative(tx, role)}

    model = os.environ.get("GEMINI_MODEL", "gemini-2.0-flash")
    base_url = os.environ.get("GEMINI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta")
    prompt = {
        "role": role,
        "transaction": tx,
        "instruction": "Write concise, factual blockchain compliance intelligence. Use only supplied evidence. Explain what happened, why it matters, and the next action for this audience.",
    }
    payload = {
        "systemInstruction": {
            "parts": [
                {
                    "text": "You are a blockchain transaction intelligence assistant for bank compliance teams."
                }
            ]
        },
        "contents": [
            {
                "role": "user",
                "parts": [
                    {
                        "text": json.dumps(prompt, indent=2)
                    }
                ],
            }
        ],
        "generationConfig": {
            "temperature": 0.2
        },
    }
    url = f"{base_url}/models/{model}:generateContent?key={api_key}"
    request = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))
        parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
        text = "".join(part.get("text", "") for part in parts).strip()
        if not text:
            raise RuntimeError("Gemini returned no text content.")
        return {
            "llmUsed": True,
            "provider": "gemini",
            "model": model,
            "narrative": text,
        }
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        if strict:
            raise RuntimeError(f"Gemini request failed with HTTP {exc.code}: {detail}") from exc
        return {
            "llmUsed": False,
            "provider": "fallback-after-llm-error",
            "llmError": f"Gemini HTTP {exc.code}",
            "llmErrorDetail": detail[:500],
            "narrative": fallback_narrative(tx, role),
        }
    except (URLError, RuntimeError) as exc:
        if strict:
            raise RuntimeError(f"Gemini request failed: {exc}") from exc
        return {
            "llmUsed": False,
            "provider": "fallback-after-llm-error",
            "llmError": "Gemini request error",
            "llmErrorDetail": str(exc),
            "narrative": fallback_narrative(tx, role),
        }


def call_ollama(tx, role):
    strict = os.environ.get("STRICT_LLM", "false").lower() == "true"
    model = os.environ.get("OLLAMA_MODEL", "llama3.1:8b")
    base_url = os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
    timeout = int(os.environ.get("OLLAMA_TIMEOUT_SECONDS", "45"))
    max_tokens = int(os.environ.get("OLLAMA_NUM_PREDICT", "220"))
    compact_tx = {
        "id": tx.get("id"),
        "chain": tx.get("chain"),
        "hash": tx.get("transactionHash"),
        "timestamp": tx.get("timestamp"),
        "client": tx.get("client", {}).get("name"),
        "kycStatus": tx.get("client", {}).get("kycStatus"),
        "fromWallet": tx.get("fromWallet"),
        "toWallet": tx.get("toWallet"),
        "contract": tx.get("contractProfile", {}).get("name"),
        "function": tx.get("functionName"),
        "method": tx.get("functionSemantics", {}).get("decodedName"),
        "businessMeaning": tx.get("functionSemantics", {}).get("businessMeaning"),
        "amount": tx.get("amount"),
        "asset": tx.get("asset"),
        "risk": tx.get("risk"),
        "anomalies": [
            {
                "ruleId": flag.get("ruleId"),
                "severity": flag.get("severity"),
                "explanation": flag.get("explanation"),
            }
            for flag in tx.get("anomalies", [])
            if flag.get("ruleId") != "NO_FLAGS"
        ],
    }
    prompt = {
        "role": role,
        "transaction": compact_tx,
        "instruction": "Write a concise blockchain compliance narrative in 3 short paragraphs: what happened, why it matters, and next action. Use only supplied evidence.",
    }
    payload = {
        "model": model,
        "stream": False,
        "system": "You are a concise blockchain transaction intelligence assistant for bank compliance teams.",
        "prompt": json.dumps(prompt, indent=2),
        "options": {
            "temperature": 0.2,
            "num_predict": max_tokens,
            "num_ctx": 4096,
        },
    }
    request = Request(
        f"{base_url}/api/generate",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
        text = data.get("response", "").strip()
        if not text:
            raise RuntimeError("Ollama returned no text content.")
        return {
            "llmUsed": True,
            "provider": "ollama",
            "model": model,
            "narrative": text,
        }
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        if strict:
            raise RuntimeError(f"Ollama request failed with HTTP {exc.code}: {detail}") from exc
        return {
            "llmUsed": False,
            "provider": "fallback-after-llm-error",
            "llmError": f"Ollama HTTP {exc.code}",
            "llmErrorDetail": detail[:500],
            "narrative": fallback_narrative(tx, role),
        }
    except (URLError, RuntimeError) as exc:
        if strict:
            raise RuntimeError(f"Ollama request failed: {exc}") from exc
        return {
            "llmUsed": False,
            "provider": "fallback-after-llm-error",
            "llmError": "Ollama request error",
            "llmErrorDetail": str(exc),
            "narrative": fallback_narrative(tx, role),
        }


def matches(tx, query):
    clean = unquote(query or "").lower().strip()
    if not clean or clean in {"all", "all transactions"}:
        return True
    terms = [
        tx.get("id", ""),
        tx.get("transactionHash", ""),
        tx.get("functionName", ""),
        tx.get("scenario", ""),
        tx.get("fromWallet", ""),
        tx.get("toWallet", ""),
        tx.get("contractProfile", {}).get("name", ""),
        tx.get("client", {}).get("name", ""),
        tx.get("client", {}).get("businessType", ""),
        tx.get("risk", {}).get("rating", ""),
        " ".join(flag.get("ruleId", "") for flag in tx.get("anomalies", [])),
        " ".join(flag.get("explanation", "") for flag in tx.get("anomalies", [])),
    ]
    haystack = " ".join(str(term) for term in terms).lower()
    aliases = {
        "off-hours": "OFF_HOURS",
        "off hours": "OFF_HOURS",
        "full balance": "FULL_BALANCE_WITHDRAWAL",
        "unknown counterparty": "UNKNOWN_COUNTERPARTY",
        "cycling": "RAPID_CYCLING",
        "fca": "high critical medium",
        "suspicious": "high critical medium",
        "withdrawals": "withdraw",
        "deposits": "deposit",
    }
    expanded = [clean] + [value.lower() for key, value in aliases.items() if key in clean]
    words = [word for word in clean.replace("-", " ").split() if len(word) > 2]
    expanded.extend(words)
    return any(term in haystack for term in expanded)


def search_transactions(query):
    scenario = query.get("scenario", ["all"])[0]
    q = query.get("q", [""])[0]
    risk = query.get("risk", [""])[0].lower()
    client = query.get("client", [""])[0].lower()
    wallet = query.get("wallet", [""])[0].lower()
    contract = query.get("contract", [""])[0].lower()
    date_from = parse_date_filter(query.get("dateFrom", [""])[0])
    date_to = parse_date_filter(query.get("dateTo", [""])[0], end=True)
    results = [enrich(tx) for tx in transactions()]
    if scenario != "all":
        results = [tx for tx in results if tx.get("scenario") == scenario]
    if risk:
        results = [tx for tx in results if tx["risk"]["rating"] == risk]
    if client:
        results = [tx for tx in results if client in tx["client"]["name"].lower()]
    if wallet:
        results = [tx for tx in results if wallet in str(tx.get("fromWallet", "")).lower() or wallet in str(tx.get("toWallet", "")).lower()]
    if contract:
        results = [tx for tx in results if contract in tx["contractProfile"]["name"].lower()]
    if date_from:
        results = [tx for tx in results if parse_timestamp(tx["timestamp"]) >= date_from]
    if date_to:
        results = [tx for tx in results if parse_timestamp(tx["timestamp"]) <= date_to]
    return [tx for tx in results if matches(tx, q)]


def build_timeline(txs):
    ordered = sorted(txs, key=lambda tx: tx["timestamp"])
    return {
        "events": [
            {
                "timestamp": tx["timestamp"],
                "transactionId": tx["id"],
                "client": tx["client"]["name"],
                "event": tx["functionSemantics"]["category"],
                "amount": tx["amount"],
                "token": tx["token"],
                "risk": tx["risk"]["rating"],
            }
            for tx in ordered
        ],
        "summary": {
            "count": len(ordered),
            "highestRisk": max([tx["risk"]["score"] for tx in ordered], default=0),
            "generatedAt": now_iso(),
        },
    }


def report_html(role, txs):
    high_risk = len([tx for tx in txs if tx["risk"]["rating"] in {"high", "critical"}])
    total_value = sum(float(tx.get("amount") or 0) for tx in txs)
    rows = "\n".join(
        f"<tr><td>{tx['id']}</td><td>{tx['timestamp']}</td><td>{tx['client']['name']}</td><td>{tx['functionName']}</td><td>{tx['token']} {float(tx.get('amount') or 0):,.2f}</td><td>{tx['risk']['rating']} ({tx['risk']['score']})</td><td>{', '.join(flag['ruleId'] for flag in tx['anomalies'])}</td><td>{narrative_preview(tx, role)}</td></tr>"
        for tx in txs
    )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Blockchain Intelligence Report</title>
<style>body{{font-family:Arial,sans-serif;margin:32px;color:#17202a}}.summary{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:20px 0}}.metric{{border:1px solid #d0d7de;padding:12px;background:#f8fafc}}table{{border-collapse:collapse;width:100%;font-size:12px}}td,th{{border:1px solid #d0d7de;padding:8px;text-align:left;vertical-align:top}}th{{background:#f6f8fa}}</style></head>
<body><h1>Blockchain Intelligence Report</h1><p>Audience: {AUDIENCES.get(role, role)}. Generated: {now_iso()}</p>
<div class="summary"><div class="metric"><strong>{len(txs)}</strong><br>Transactions</div><div class="metric"><strong>{high_risk}</strong><br>High or critical risk</div><div class="metric"><strong>{total_value:,.2f}</strong><br>Total value</div></div>
<table><thead><tr><th>ID</th><th>Timestamp</th><th>Client</th><th>Function</th><th>Amount</th><th>Risk</th><th>Rules</th><th>Narrative</th></tr></thead><tbody>{rows}</tbody></table></body></html>"""


def minimal_pdf(text):
    safe = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 40 760 Td ({safe[:1800]}) Tj ET"
    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Length {len(stream.encode('latin-1', 'ignore'))} >>\nstream\n{stream}\nendstream",
    ]
    body = "%PDF-1.4\n"
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(body.encode("latin-1")))
        body += f"{index} 0 obj\n{obj}\nendobj\n"
    xref = len(body.encode("latin-1"))
    body += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n"
    for offset in offsets[1:]:
        body += f"{offset:010d} 00000 n \n"
    body += f"trailer << /Root 1 0 R /Size {len(objects) + 1} >>\nstartxref\n{xref}\n%%EOF\n"
    return body.encode("latin-1", "ignore")


def fetch_rpc_transaction(tx_hash):
    rpc_url = os.environ.get("ETH_RPC_URL", "").strip()
    if not rpc_url:
        raise RuntimeError("ETH_RPC_URL is not configured.")
    payload = {"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionByHash", "params": [tx_hash]}
    request = Request(rpc_url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"}, method="POST")
    with urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode("utf-8"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stdout.write("%s - %s\n" % (self.address_string(), fmt % args))

    def do_OPTIONS(self):
        json_response(self, {"ok": True})

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        try:
            if path == "/":
                self.send_response(302)
                self.send_header("Location", os.environ.get("FRONTEND_URL", "http://localhost:3000"))
                self.end_headers()
            elif path == "/api/health":
                provider = os.environ.get("LLM_PROVIDER", "openai").strip().lower()
                if provider == "gemini":
                    llm_configured = bool(os.environ.get("GEMINI_API_KEY"))
                elif provider == "ollama":
                    llm_configured = True
                else:
                    llm_configured = bool(os.environ.get("OPENAI_API_KEY"))
                json_response(self, {"ok": True, "database": "json-files", "llmProvider": provider, "llmConfigured": llm_configured, "rpcConfigured": bool(os.environ.get("ETH_RPC_URL"))})
            elif path == "/api/domain-model":
                json_response(self, DOMAIN_MODEL)
            elif path == "/api/clients":
                json_response(self, clients())
            elif path.startswith("/api/clients/"):
                client_id = path.rsplit("/", 1)[-1]
                found = next((client for client in clients() if client["id"] == client_id), None)
                json_response(self, found or {"error": "Client not found"}, 200 if found else 404)
            elif path.startswith("/api/wallets/"):
                json_response(self, wallet_profile(unquote(path.rsplit("/", 1)[-1])))
            elif path == "/api/contracts":
                json_response(self, contracts())
            elif path == "/api/blockchain/method-signatures":
                json_response(self, KNOWN_METHOD_SIGNATURES)
            elif path == "/api/anomaly-rules" or path == "/api/risk-rules":
                json_response(self, rules())
            elif path == "/api/transactions" or path == "/api/search":
                json_response(self, search_transactions(query))
            elif path.startswith("/api/transactions/"):
                found = transaction_by_id(unquote(path.rsplit("/", 1)[-1]))
                json_response(self, enrich(found) if found else {"error": "Transaction not found"}, 200 if found else 404)
            elif path == "/api/investigations":
                json_response(self, investigations())
            elif path.startswith("/api/investigations/"):
                inv_id = path.rsplit("/", 1)[-1]
                found = next((item for item in investigations() if item["id"] == inv_id), None)
                json_response(self, found or {"error": "Investigation not found"}, 200 if found else 404)
            elif path == "/api/report/html":
                role = query.get("role", ["compliance"])[0]
                html = report_html(role, search_transactions(query))
                bytes_response(self, html.encode("utf-8"), "text/html; charset=utf-8")
            elif path == "/api/report/pdf":
                role = query.get("role", ["compliance"])[0]
                text = f"Blockchain Intelligence Report | Audience: {AUDIENCES.get(role, role)} | Items: {len(search_transactions(query))}"
                bytes_response(self, minimal_pdf(text), "application/pdf")
            else:
                json_response(self, {"error": "Endpoint not found"}, 404)
        except Exception as exc:
            json_response(self, {"error": str(exc)}, 500)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            body = parse_body(self)
            if path in {"/api/transactions", "/api/transactions/upload"}:
                incoming = body.get("transactions", body if isinstance(body, list) else [body])
                current = transactions()
                existing = {item.get("id") for item in current}
                created = []
                for item in incoming:
                    normalized = normalize_transaction(item)
                    if normalized["id"] in existing:
                        continue
                    current.append(normalized)
                    created.append(enrich(normalized))
                write_json("transactions.json", current)
                json_response(self, {"created": created, "count": len(created)}, 201)
            elif path == "/api/risk-score":
                tx = enrich(transaction_by_id(body.get("transactionId")) or body)
                json_response(self, {"transactionId": tx["id"], "risk": tx["risk"], "anomalies": tx["anomalies"]})
            elif path == "/api/detect-anomalies":
                tx = enrich(transaction_by_id(body.get("transactionId")) or body)
                json_response(self, {"transactionId": tx["id"], "anomalies": tx["anomalies"], "auditTrail": tx["auditTrail"]})
            elif path in {"/api/generate-narrative", "/api/narrative"}:
                role = body.get("role", "compliance")
                found = transaction_by_id(body.get("transactionId"))
                if not found:
                    json_response(self, {"error": "Transaction not found"}, 404)
                    return
                tx = enrich(found)
                json_response(self, {**call_llm(tx, role), "transaction": tx})
            elif path == "/api/decode":
                json_response(self, decode_method_signature(body))
            elif path == "/api/timeline":
                ids = set(body.get("transactionIds", []))
                txs = [enrich(tx) for tx in transactions() if not ids or tx.get("id") in ids]
                json_response(self, build_timeline(txs))
            elif path == "/api/investigation":
                ids = body.get("transactionIds", [])
                txs = [enrich(tx) for tx in transactions() if tx.get("id") in ids]
                inv = {
                    "id": body.get("id") or f"INV-{uuid.uuid4().hex[:8].upper()}",
                    "transactions": ids,
                    "detectedRisks": [tx["risk"] for tx in txs],
                    "evidence": [{"transactionId": tx["id"], "hash": tx["transactionHash"], "rules": [flag["ruleId"] for flag in tx["anomalies"]]} for tx in txs],
                    "analystNotes": body.get("analystNotes", ""),
                    "currentStatus": body.get("currentStatus", "Open"),
                    "finalDecision": body.get("finalDecision"),
                    "createdAt": now_iso(),
                }
                records = investigations()
                records.append(inv)
                write_json("investigations.json", records)
                json_response(self, inv, 201)
            elif path == "/api/blockchain/rpc/transaction":
                raw = fetch_rpc_transaction(body.get("txHash"))
                json_response(self, {"source": "ethereum-json-rpc", "raw": raw})
            elif path == "/api/blockchain/rpc/import":
                raw = fetch_rpc_transaction(body.get("txHash"))
                result = raw.get("result") or {}
                normalized = normalize_transaction({
                    "transactionHash": result.get("hash"),
                    "fromWallet": result.get("from"),
                    "toWallet": result.get("to"),
                    "value": int(result.get("value", "0x0"), 16) / 10**18,
                    "token": "ETH",
                    "contract": result.get("to"),
                    "functionName": "transfer",
                    "source": "ethereum-json-rpc",
                })
                current = transactions()
                current.append(normalized)
                write_json("transactions.json", current)
                json_response(self, enrich(normalized), 201)
            else:
                json_response(self, {"error": "Endpoint not found"}, 404)
        except HTTPError as exc:
            json_response(self, {"error": f"External API HTTP error: {exc.code}"}, 502)
        except URLError as exc:
            json_response(self, {"error": f"External API connection error: {exc.reason}"}, 502)
        except Exception as exc:
            json_response(self, {"error": str(exc)}, 500)


if __name__ == "__main__":
    load_env_file()
    port = int(os.environ.get("PORT", "8787"))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Backend running at http://127.0.0.1:{port}")
    print(f"JSON database: {DATA_DIR}")
    server.serve_forever()
