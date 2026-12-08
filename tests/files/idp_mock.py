#!/usr/bin/env python3
import base64
import http.server
import json
import socket
import ssl
import time
import urllib.parse
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

ISSUER = f"https://{socket.gethostname()}:8443"
KID = "mock-idp-key-1"

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_numbers = private_key.public_key().public_numbers()


def b64url_uint(val):
    byte_len = (val.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(
        val.to_bytes(byte_len, "big")).rstrip(b"=").decode("ascii")


JWKS = {
    "keys": [
        {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": KID,
            "n": b64url_uint(public_numbers.n),
            "e": b64url_uint(public_numbers.e),
        }
    ]
}

DISCOVERY = {
    "issuer": ISSUER,
    "authorization_endpoint": f"{ISSUER}/authorize",
    "token_endpoint": f"{ISSUER}/token",
    "userinfo_endpoint": f"{ISSUER}/userinfo",
    "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
    "response_types_supported": ["code", "id_token", "token id_token"],
    "subject_types_supported": ["public"],
    "id_token_signing_alg_values_supported": ["RS256"],
}


class OIDCRequestHandler(http.server.BaseHTTPRequestHandler):
    def _send_json(self, data, status=200):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/.well-known/openid-configuration":
            self._send_json(DISCOVERY)
        elif parsed.path == "/.well-known/jwks.json":
            self._send_json(JWKS)
        elif parsed.path == "/issue":
            qs = urllib.parse.parse_qs(parsed.query)
            now = int(time.time())
            payload = {
                "iss": qs.get("iss", [ISSUER])[0],
                "sub": qs.get("sub", ["federated-user"])[0],
                "aud": qs.get("aud", ["keystone"])[0],
                "email": qs.get("email", ["federated-user@example.com"])[0],
                "iat": now,
                "exp": now + 3600,
            }
            for k, v in qs.items():
                if k not in payload:
                    payload[k] = v[0] if len(v) == 1 else v
            token = jwt.encode(
                payload, private_key, algorithm="RS256", headers={"kid": KID})
            self._send_json(
                {"access_token": token,
                 "id_token": token,
                 "token_type": "Bearer"}
            )
        else:
            self._send_json({"error": "not_found"}, status=404)


if __name__ == "__main__":
    server = http.server.HTTPServer(("0.0.0.0", 8443), OIDCRequestHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile="/opt/idp/tls.crt", keyfile="/opt/idp/tls.key")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
