import os
import json
import time
import grpc
import asyncio
import inspect
from datetime import datetime
from concurrent import futures

import envoy.service.auth.v3.external_auth_pb2 as auth_pb2
import envoy.service.auth.v3.external_auth_pb2_grpc as auth_pb2_grpc
import envoy.service.auth.v3.attribute_context_pb2 as attribute_context_pb2
from envoy.type.v3 import http_status_pb2 as http_status_pb2

try:
    from google.rpc import status_pb2 as google_status_pb2
    from google.rpc import code_pb2 as google_code_pb2
except Exception:
    google_status_pb2 = None
    google_code_pb2 = None


# ── Config ────────────────────────────────────────────────────────────────────
WALLET_PATH = os.environ.get("WALLET_PATH", "/wallet")
OPA_GRPC_URL = os.environ.get("OPA_GRPC_URL", "opa-service.ricplt.svc.cluster.local:9191")
XAPP_NAME = os.environ.get("XAPP_NAME", "unknown-xapp")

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


# ── Envoy deny response ───────────────────────────────────────────────────────
def deny_response(reason="Access denied"):
    print(f"[AGENT] DENY: {reason}")

    if google_status_pb2 is not None:
        return auth_pb2.CheckResponse(
            status=google_status_pb2.Status(
                code=google_code_pb2.PERMISSION_DENIED,
                message=reason,
            ),
            denied_response=auth_pb2.DeniedHttpResponse(
                status=http_status_pb2.HttpStatus(
                    code=http_status_pb2.StatusCode.Value("Forbidden")
                ),
                body=reason,
            ),
        )

    # Fallback for older generated protobuf packages
    return auth_pb2.CheckResponse(
        status=http_status_pb2.HttpStatus(
            code=http_status_pb2.StatusCode.Value("Forbidden")
        )
    )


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


def action_to_permission(action):
    """
    Maps SDL/Redis style actions to VC permissions.
    Adjust this later if your OPA policy uses different action names.
    """
    if not action:
        return None

    action = action.upper()

    if action in ["GET", "READ", "MGET", "EXISTS"]:
        return "read"

    if action in ["SET", "WRITE", "POST", "PUT", "DELETE", "DEL"]:
        return "write"

    return action.lower()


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

        print(f"[AGENT] DID ownership verified: {xapp_did}")
        return True

    except Exception as e:
        print(f"[AGENT] VP verification error: {e}")
        return False


# ── Optional local VC permission check ────────────────────────────────────────
def local_vc_permission_check(claims, request_headers):
    """
    This does a simple local pre-check before OPA.
    OPA remains the final policy decision point.
    """
    action = request_headers.get("x-sdl-action", "SET")
    required_permission = action_to_permission(action)

    if required_permission and required_permission not in claims["permissions"]:
        print(f"[AGENT] VC permission check failed. Required={required_permission}, VC={claims['permissions']}")
        return False

    req_namespace = request_headers.get("x-sdl-namespace")

    if req_namespace:
        if req_namespace not in claims["allowed_namespaces"]:
            print(f"[AGENT] VC namespace check failed. Requested={req_namespace}, VC={claims['allowed_namespaces']}")
            return False

    return True


# ── Query OPA via gRPC ────────────────────────────────────────────────────────
def query_opa_grpc(claims, request_headers):
    try:
        headers = {
            "x-app-id": claims["xapp_name"],
            "x-sdl-action": request_headers.get("x-sdl-action", "SET"),
            "x-vc-verified": "true",
            "x-ric-issuer-did": ISSUER_DATA.get("issuer_did", ""),
            "x-ric-sov-did": claims.get("ric_issuer_sov_did", ""),
            "x-xapp-did": claims.get("xapp_did", ""),
            "x-xapp-sov-did": claims.get("xapp_sov_did", ""),
            "x-allowed-namespaces": ",".join(claims.get("allowed_namespaces", [])),
            "x-permissions": ",".join(claims.get("permissions", [])),
        }

        # Preserve useful original request headers if present
        for key in [":method", ":path", "x-sdl-namespace", "x-sdl-action"]:
            if key in request_headers:
                headers[key] = request_headers[key]

        with grpc.insecure_channel(OPA_GRPC_URL) as channel:
            stub = auth_pb2_grpc.AuthorizationStub(channel)
            opa_request = auth_pb2.CheckRequest(
                attributes=attribute_context_pb2.AttributeContext(
                    request=attribute_context_pb2.AttributeContext.Request(
                        http=attribute_context_pb2.AttributeContext.HttpRequest(
                            headers=headers
                        )
                    )
                )
            )

            opa_response = stub.Check(opa_request)
            print("[AGENT] OPA gRPC response received")
            return opa_response

    except Exception as e:
        print(f"[AGENT] OPA gRPC error: {e}")
        return deny_response("OPA error")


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


# ── gRPC Check handler ────────────────────────────────────────────────────────
class AuthzServicer(auth_pb2_grpc.AuthorizationServicer):

    def Check(self, request, context):
        timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        print(f"\n[AGENT] [{timestamp}] CheckRequest for {XAPP_NAME}")

        if not VC_STARTUP_OK:
            return deny_response("VC startup verification failed")

        request_headers = dict(request.attributes.request.http.headers)

        # Step 1: Extract and validate VC claims
        claims = extract_claims()
        if claims is None:
            return deny_response("Invalid or expired VC")

        print(f"[AGENT] VC claims: namespaces={claims['allowed_namespaces']} permissions={claims['permissions']}")

        # Step 2: Prove xApp owns DID key using VP
        nonce = f"req-{XAPP_NAME}-{int(time.time())}"
        if not verify_did_ownership(nonce):
            return deny_response("DID ownership verification failed")

        # Step 3: Simple local VC permission check
        if not local_vc_permission_check(claims, request_headers):
            return deny_response("VC permission check failed")

        # Step 4: OPA final decision
        print(f"[AGENT] DID/VC verified. Querying OPA for {claims['xapp_name']}...")
        return query_opa_grpc(claims, request_headers)


if __name__ == "__main__":
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=5))
    auth_pb2_grpc.add_AuthorizationServicer_to_server(AuthzServicer(), server)
    server.add_insecure_port("[::]:50051")

    print("[AGENT] Auth Agent DID/VC mode started on port 50051")
    server.start()

    try:
        server.wait_for_termination()
    except KeyboardInterrupt:
        print("\n[AGENT] Shutdown requested by user")
        server.stop(0)
        print("[AGENT] Auth Agent stopped cleanly")
