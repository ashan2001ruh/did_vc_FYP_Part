import os
import sys
import json
import time
import asyncio
import inspect
import requests
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

# Force Python to flush standard output immediately for real-time Kubernetes logs
sys.stdout.reconfigure(line_buffering=True)

# ── Config ────────────────────────────────────────────────────────────────────
WALLET_PATH = os.environ.get("WALLET_PATH", "/wallet")
XAPP_NAME = os.environ.get("XAPP_NAME", "unknown-xapp")

# Automatically switch from the gRPC port (9191) to the REST port (8181) for OPA
OPA_HOST = os.environ.get("OPA_HOST", "opa-service.ricplt.svc.cluster.local")
OPA_REST_URL = f"http://{OPA_HOST}:8181/v1/data/envoy/authz"

# Should come from ric-vc-config ConfigMap
TRUSTED_RIC_DID = os.environ.get("RIC_DID", "KewdxLKBU9Fgu5aac8PH4R")


# ── DIDKit wrapper for DIDKit 0.3.3 ───────────────────────────────────────────
def didkit_call(fn, *args):
    async def runner():
        result = fn(*args)
        if inspect.isawaitable(result):
            result = await result
        return result

    return asyncio.run(runner())


# ── Helper functions ──────────────────────────────────────────────────────────
def read_json_file(path):
    with open(path, "r") as f:
        return json.load(f)


def did_key_vm(did):
    """
    For did:key:z6Mkabc..., verification method is:
    did:key:z6Mkabc...#z6Mkabc...
    """
    fragment = did.split(":")[-1]
    return f"{did}#{fragment}"


def parse_json_list(value):
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception:
            return [v.strip() for v in value.split(",") if v.strip()]
    return []


# ── Load wallet at startup ────────────────────────────────────────────────────
def load_wallet():
    did_path = os.path.join(WALLET_PATH, "did.json")
    vc_path = os.path.join(WALLET_PATH, "vc.json")
    issuer_path = os.path.join(WALLET_PATH, "issuer.json")

    if not os.path.exists(did_path):
        print(f"[AGENT] ERROR: Missing {did_path}")
        return None, None, None, None

    if not os.path.exists(vc_path):
        print(f"[AGENT] ERROR: Missing {vc_path}")
        return None, None, None, None

    if not os.path.exists(issuer_path):
        print(f"[AGENT] ERROR: Missing {issuer_path}")
        return None, None, None, None

    did_data = read_json_file(did_path)
    vc_data = read_json_file(vc_path)
    issuer_data = read_json_file(issuer_path)

    # xApp private key must be in did.json
    xapp_jwk = did_data.get("jwk")
    if not xapp_jwk:
        print("[AGENT] ERROR: xApp private JWK missing in did.json")
        return None, None, None, None

    # issuer.json must contain only public issuer data
    if "jwk" in issuer_data or "issuer_jwk" in issuer_data:
        print("[AGENT] ERROR: issuer.json contains issuer private key. Unsafe wallet.")
        return None, None, None, None

    print("[AGENT] Wallet loaded")
    print(f"[AGENT] xApp DID       : {did_data.get('did')}")
    print(f"[AGENT] xApp Sov DID   : {did_data.get('sov_did')}")
    print(f"[AGENT] RIC Issuer DID : {issuer_data.get('issuer_did')}")
    print(f"[AGENT] RIC Sov DID    : {issuer_data.get('ric_sov_did')}")
    print(f"[AGENT] Trusted RIC DID: {TRUSTED_RIC_DID}")

    return did_data, vc_data, issuer_data, xapp_jwk


# ── Verify VC at startup ──────────────────────────────────────────────────────
def verify_vc_at_startup():
    if DID_DATA is None or VC_DATA is None or ISSUER_DATA is None:
        return False

    try:
        import didkit

        vc_issuer = VC_DATA.get("issuer")
        trusted_issuer = ISSUER_DATA.get("issuer_did")

        if vc_issuer != trusted_issuer:
            print("[AGENT] ERROR: VC issuer mismatch")
            print(f"[AGENT] VC issuer      : {vc_issuer}")
            print(f"[AGENT] Trusted issuer : {trusted_issuer}")
            return False

        issuer_ric_did = ISSUER_DATA.get("ric_sov_did")
        if issuer_ric_did != TRUSTED_RIC_DID:
            print("[AGENT] ERROR: issuer.json RIC DID mismatch")
            print(f"[AGENT] issuer.json RIC DID : {issuer_ric_did}")
            print(f"[AGENT] trusted RIC DID     : {TRUSTED_RIC_DID}")
            return False

        subj = VC_DATA.get("credentialSubject", {})
        vc_ric_did = subj.get("ric_issuer_sov_did")

        if vc_ric_did != TRUSTED_RIC_DID:
            print("[AGENT] ERROR: VC subject RIC DID mismatch")
            print(f"[AGENT] VC RIC DID      : {vc_ric_did}")
            print(f"[AGENT] Trusted RIC DID : {TRUSTED_RIC_DID}")
            return False

        vc_xapp_name = subj.get("xapp_name")
        if XAPP_NAME != "unknown-xapp" and vc_xapp_name != XAPP_NAME:
            print("[AGENT] ERROR: VC xApp name mismatch")
            print(f"[AGENT] VC xApp name  : {vc_xapp_name}")
            print(f"[AGENT] Env XAPP_NAME : {XAPP_NAME}")
            return False

        verify_raw = didkit_call(
            didkit.verify_credential,
            json.dumps(VC_DATA),
            "{}",
        )
        verify_result = json.loads(verify_raw)

        if verify_result.get("errors"):
            print(f"[AGENT] ERROR: VC cryptographic verification failed: {verify_result['errors']}")
            return False

        print("[AGENT] VC issuer, RIC DID, xApp name, and signature verified")
        return True

    except Exception as e:
        print(f"[AGENT] VC startup verification error: {e}")
        return False


# ── Extract claims from VC ────────────────────────────────────────────────────
def extract_claims():
    try:
        subj = VC_DATA.get("credentialSubject", {})

        valid_until = subj.get("valid_until")
        if valid_until:
            now = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
            if now > valid_until:
                print(f"[AGENT] VC expired at {valid_until}")
                return None

        allowed_namespaces = parse_json_list(subj.get("allowed_namespaces", []))
        permissions = parse_json_list(subj.get("permissions", []))

        return {
            "xapp_name": subj.get("xapp_name", XAPP_NAME),
            "xapp_did": subj.get("id"),
            "xapp_sov_did": subj.get("sov_did"),
            "allowed_namespaces": allowed_namespaces,
            "permissions": permissions,
            "ric_issuer_sov_did": subj.get("ric_issuer_sov_did"),
            "schema_id": subj.get("schema_id"),
            "cred_def_id": subj.get("cred_def_id"),
            "valid_until": valid_until,
        }

    except Exception as e:
        print(f"[AGENT] Claim extraction error: {e}")
        return None


# ── Verify xApp DID ownership using VP ────────────────────────────────────────
def verify_did_ownership(nonce):
    try:
        import didkit

        xapp_did = DID_DATA.get("did")
        xapp_jwk = XAPP_JWK

        if not xapp_did or not xapp_jwk:
            print("[AGENT] Missing xApp DID or private JWK")
            return False

        xapp_vm = did_key_vm(xapp_did)

        vp = {
            "@context": [
                "https://www.w3.org/2018/credentials/v1",
                "https://w3id.org/security/suites/ed25519-2020/v1",
            ],
            "type": ["VerifiablePresentation"],
            "verifiableCredential": [VC_DATA],
        }

        proof_options = {
            "type": "Ed25519Signature2020",
            "verificationMethod": xapp_vm,
            "proofPurpose": "authentication",
            "challenge": nonce,
            "domain": "ric.internal",
        }

        signed_vp = didkit_call(
            didkit.issue_presentation,
            json.dumps(vp),
            json.dumps(proof_options),
            xapp_jwk,
        )

        verify_raw = didkit_call(
            didkit.verify_presentation,
            signed_vp,
            json.dumps({
                "challenge": nonce,
                "domain": "ric.internal",
            }),
        )

        verify_result = json.loads(verify_raw)

        if verify_result.get("errors"):
            print(f"[AGENT] VP verification failed: {verify_result['errors']}")
            return False

        return True

    except Exception as e:
        print(f"[AGENT] VP verification error: {e}")
        return False


# ── Query OPA via REST ────────────────────────────────────────────────────────
def query_opa_rest(claims, redis_command, redis_key):
    try:
        # Construct payload with xapp_name, xapp_did, and VC claims
        payload = {
            "input": {
                "attributes": {
                    "request": {
                        "http": {
                            "headers": {
                                "x-app-name": claims.get("xapp_name", "UNKNOWN"),
                                "x-app-did": claims.get("xapp_did", "UNKNOWN"),
                                "x-sdl-action": redis_command,
                                "x-sdl-key": redis_key,
                                "x-vc-verified": "true",
                                "x-permissions": ",".join(claims.get("permissions", [])),
                                "x-allowed-namespaces": ",".join(claims.get("allowed_namespaces", []))
                            }
                        }
                    }
                }
            }
        }
        
        resp = requests.post(OPA_REST_URL, json=payload, timeout=2)
        if resp.status_code == 200:
            return resp.json().get("result", {}).get("allow", False)
        else:
            print(f"[AGENT] OPA returned HTTP {resp.status_code}: {resp.text}")
            return False
            
    except Exception as e:
        print(f"[AGENT] OPA REST query error: {e}")
        return False


# ── Startup ───────────────────────────────────────────────────────────────────
print(f"[AGENT] Starting Auth Agent for {XAPP_NAME}")

DID_DATA, VC_DATA, ISSUER_DATA, XAPP_JWK = load_wallet()

VC_STARTUP_OK = False
if DID_DATA is not None and VC_DATA is not None and ISSUER_DATA is not None:
    VC_STARTUP_OK = verify_vc_at_startup()

if VC_STARTUP_OK:
    print("[AGENT] DID/VC startup verification passed")
else:
    print("[AGENT] DID/VC startup verification failed. All requests will be denied.")


# ── HTTP Request Handler ──────────────────────────────────────────────────────
class AuthHandler(BaseHTTPRequestHandler):
    
    # Suppress default HTTP logging to keep the console clean
    def log_message(self, format, *args):
        pass

    def do_POST(self):
        timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        
        # Read the command and key injected by the Go WASM filter
        redis_command = self.headers.get("x-redis-command", "UNKNOWN")
        redis_key = self.headers.get("x-redis-key", "UNKNOWN")
        
        print(f"\n[AGENT] [{timestamp}] Auth Check | CMD: {redis_command} | KEY: {redis_key}")

        if not VC_STARTUP_OK:
            self.send_error_response(403, "VC Verification Failed at Startup")
            return

        claims = extract_claims()
        if claims is None:
            self.send_error_response(403, "Invalid VC")
            return
            
        nonce = f"req-{XAPP_NAME}-{int(time.time())}"
        if not verify_did_ownership(nonce):
            self.send_error_response(403, "VP Signature Failed")
            return
            
        print(f"[AGENT] Cryptography verified for {claims.get('xapp_name')} ({claims.get('xapp_did')}). Offloading to OPA...")

        # Hand off directly to OPA without any local namespace checks
        if query_opa_rest(claims, redis_command, redis_key):
            print("[AGENT] OPA Check Passed. Returning 200 OK.")
            self.send_response(200)
            self.end_headers()
        else:
            self.send_error_response(403, "OPA Policy Denied")

    def send_error_response(self, code, msg):
        print(f"[AGENT] DENY: {msg}")
        self.send_response(code)
        self.end_headers()
        self.wfile.write(msg.encode("utf-8"))


if __name__ == "__main__":
    print("[AGENT] Auth Agent DID/VC HTTP Server started on port 50051")
    server = HTTPServer(("0.0.0.0", 50051), AuthHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[AGENT] Shutdown requested by user")
        server.server_close()
        print("[AGENT] Auth Agent stopped cleanly")
