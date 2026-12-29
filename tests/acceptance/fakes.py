"""Local fakes for S3 (checking SigV4), EC2 metadata and a proxy."""

import calendar
import email.utils
import hashlib
import hmac
import http.server
import json
import os
import re
import select
import socket
import ssl
import subprocess
import threading
import time
import urllib.parse
from xml.sax.saxutils import escape

ACCESS_KEY = "AKIDEXAMPLE"
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

AWS_HOST = re.compile(
    r"^(?:(?P<bucket>[^.]+)\.)?s3\.(?P<region>[a-z0-9-]+)\.amazonaws\.com"
    r"(?:\.cn)?$"
)
AUTH = re.compile(
    r"^AWS4-HMAC-SHA256 Credential=(?P<key>[^/]+)/(?P<date>\d{8})/"
    r"(?P<region>[^/]+)/s3/aws4_request, ?SignedHeaders=(?P<signed>[^,]+), ?"
    r"Signature=(?P<signature>[0-9a-f]{64})$"
)


def make_cert(directory, hosts=()):
    """Create a self-signed certificate for localhost and the given hosts."""
    cert = os.path.join(directory, "cert.pem")
    key = os.path.join(directory, "key.pem")
    san = ",".join(
        ["DNS:localhost", "IP:127.0.0.1"] + ["DNS:" + host for host in hosts]
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key,
            "-out",
            cert,
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=" + san,
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def _sign(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, handler, fake):
        self.fake = fake
        super().__init__(("127.0.0.1", 0), handler)


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", headers=None):
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)


class _Service:
    """Run a handler class on a background thread."""

    handler = None

    def start(self, ssl_context=None):
        self.server = _Server(self.handler, self)
        if ssl_context is not None:
            self.server.socket = ssl_context.wrap_socket(
                self.server.socket, server_side=True
            )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class _S3Handler(_Handler):
    def do_GET(self):
        fake = self.server.fake
        path, _, query = self.path.partition("?")
        record = {
            "method": self.command,
            "host": self.headers.get("Host"),
            "path": path,
            "headers": dict(self.headers),
        }
        fake.requests.append(record)

        host = self.headers.get("Host", "").split(":")[0]
        aws = AWS_HOST.match(host)
        if aws:
            host_region = aws.group("region")
            bucket = aws.group("bucket")
        else:
            host_region = None
            bucket = (
                host[: -len(".localhost")]
                if host.endswith(".localhost")
                else None
            )
        if bucket is None:
            bucket, _, key = path.lstrip("/").partition("/")
        else:
            key = path.lstrip("/")
        key = urllib.parse.unquote(key)
        record.update(bucket=bucket, key=key)

        if bucket not in fake.buckets:
            return self._error(
                404, "NoSuchBucket", "The specified bucket does not exist"
            )
        bucket_region = fake.buckets[bucket]
        if host_region is not None and host_region != bucket_region:
            return self._error(
                301,
                "PermanentRedirect",
                "The bucket you are attempting to access must be addressed "
                "using the specified endpoint.",
                {"x-amz-bucket-region": bucket_region},
            )

        problem = self._check_signature(
            path, query, host_region or fake.endpoint_region
        )
        if problem:
            return self._error(*problem)

        obj = fake.objects.get((bucket, key))
        if obj is None:
            return self._error(
                404, "NoSuchKey", "The specified key does not exist."
            )
        data, mtime = obj
        headers = {
            "Last-Modified": email.utils.formatdate(mtime, usegmt=True),
            "ETag": f'"{hashlib.md5(data).hexdigest()}"',
            "Accept-Ranges": "bytes",
            "Content-Type": "application/octet-stream",
        }

        since = self.headers.get("If-Unmodified-Since")
        if since:
            limit = email.utils.parsedate_to_datetime(since).timestamp()
            if mtime > limit:
                return self._error(
                    412,
                    "PreconditionFailed",
                    "At least one of the pre-conditions you "
                    "specified did not hold",
                )

        match = re.match(r"bytes=(\d+)-(\d*)$", self.headers.get("Range", ""))
        if match:
            start = int(match.group(1))
            end = int(match.group(2)) if match.group(2) else len(data) - 1
            if start >= len(data):
                headers = {"Content-Range": f"bytes */{len(data)}"}
                return self._error(
                    416,
                    "InvalidRange",
                    "The requested range is not satisfiable",
                    headers,
                )
            end = min(end, len(data) - 1)
            headers["Content-Range"] = f"bytes {start}-{end}/{len(data)}"
            return self._send(206, data[start : end + 1], headers)
        return self._send(200, data, headers)

    def _check_signature(self, path, query, region):
        fake = self.server.fake
        match = AUTH.match(self.headers.get("Authorization", ""))
        if not match:
            return 403, "AccessDenied", "Access Denied"
        creds = fake.credentials.get(match.group("key"))
        if creds is None:
            return (
                403,
                "InvalidAccessKeyId",
                "The AWS Access Key Id you provided does not exist in our "
                "records.",
            )
        secret, token = creds
        if match.group("region") != region:
            return (
                400,
                "AuthorizationHeaderMalformed",
                "The authorization header is malformed; the region "
                f"'{match.group('region')}' is wrong; expecting '{region}'",
            )

        signed = match.group("signed").split(";")
        for required in ("host", "x-amz-date", "x-amz-content-sha256"):
            if required not in signed:
                return 403, "AccessDenied", f"Header {required} must be signed"
        if token is not None:
            if (
                self.headers.get("x-amz-security-token") != token
                or "x-amz-security-token" not in signed
            ):
                return (
                    403,
                    "InvalidToken",
                    "The provided token is malformed or otherwise invalid.",
                )
        if self.headers.get("x-amz-content-sha256") != EMPTY_SHA256:
            return (
                400,
                "XAmzContentSHA256Mismatch",
                "The provided x-amz-content-sha256 header does not match "
                "what was computed.",
            )

        amzdate = self.headers.get("x-amz-date", "")
        try:
            when = calendar.timegm(time.strptime(amzdate, "%Y%m%dT%H%M%SZ"))
        except ValueError:
            return 403, "AccessDenied", "Invalid x-amz-date"
        if abs(time.time() - when) > 15 * 60:
            return (
                403,
                "RequestTimeTooSkewed",
                "The difference between the request time and the current "
                "time is too large.",
            )

        canonical_headers = "".join(
            f"{name}:{' '.join((self.headers.get(name) or '').split())}\n"
            for name in signed
        )
        canonical = "\n".join(
            [
                self.command,
                path,
                query,
                canonical_headers,
                ";".join(signed),
                self.headers["x-amz-content-sha256"],
            ]
        )
        scope = f"{match.group('date')}/{region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amzdate,
                scope,
                hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            ]
        )
        key = _sign(("AWS4" + secret).encode("utf-8"), match.group("date"))
        for part in (region, "s3", "aws4_request"):
            key = _sign(key, part)
        expected = hmac.new(
            key, string_to_sign.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, match.group("signature")):
            return (
                403,
                "SignatureDoesNotMatch",
                "The request signature we calculated does not match the "
                "signature you provided.",
            )
        return None

    def _error(self, status, code, message, headers=None):
        body = (
            f'<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>{code}'
            f"</Code><Message>{escape(message)}</Message></Error>"
        ).encode()
        headers = dict(headers or {})
        headers["Content-Type"] = "application/xml"
        self._send(status, body, headers)


class FakeS3(_Service):
    """An HTTPS server answering S3 GetObject requests."""

    handler = _S3Handler

    def __init__(self, cert, key, endpoint_region="us-east-1"):
        self.cert = cert
        self.key = key
        self.endpoint_region = endpoint_region
        self.buckets = {}
        self.objects = {}
        self.credentials = {ACCESS_KEY: (SECRET_KEY, None)}
        self.requests = []

    def start(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert, self.key)
        return super().start(context)

    def add_bucket(self, bucket, region="us-east-1"):
        self.buckets[bucket] = region

    def put(self, bucket, key, data, mtime=None):
        if mtime is None:
            mtime = int(time.time()) - 60
        self.objects[(bucket, key)] = (data, int(mtime))

    def gets(self, bucket=None):
        return [
            r
            for r in self.requests
            if bucket is None or r.get("bucket") == bucket
        ]


class _IMDSHandler(_Handler):
    def do_PUT(self):
        fake = self.server.fake
        fake.requests.append(("PUT", self.path))
        if self.path != "/latest/api/token" or not self.headers.get(
            "X-aws-ec2-metadata-token-ttl-seconds"
        ):
            return self._send(400)
        self._send(200, fake.token.encode("ascii"))

    def do_GET(self):
        fake = self.server.fake
        fake.requests.append(("GET", self.path))
        if self.headers.get("X-aws-ec2-metadata-token") != fake.token:
            return self._send(401)
        prefix = "/latest/meta-data/iam/security-credentials/"
        if self.path == prefix:
            return self._send(200, fake.role.encode("utf-8"))
        if self.path == prefix + urllib.parse.quote(fake.role, safe=""):
            return self._send(200, json.dumps(fake.role_credentials).encode())
        if self.path == "/latest/dynamic/instance-identity/document":
            document = {"region": fake.region}
            return self._send(200, json.dumps(document).encode())
        self._send(404)


class FakeIMDS(_Service):
    """An IMDSv2-only EC2 instance metadata service."""

    handler = _IMDSHandler

    def __init__(self, region="us-east-1", role="apt-repo-reader"):
        self.region = region
        self.role = role
        self.token = "imds-session-token"
        self.role_credentials = {
            "Code": "Success",
            "Type": "AWS-HMAC",
            "AccessKeyId": "ASIAIMDSEXAMPLE",
            "SecretAccessKey": "imds/secret/key",
            "Token": "imds-sts-session-token",
            "Expiration": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 60 * 60)
            ),
        }
        self.requests = []

    def install(self, s3):
        """Let fake S3 accept the role credentials this service hands out."""
        creds = self.role_credentials
        s3.credentials[creds["AccessKeyId"]] = (
            creds["SecretAccessKey"],
            creds["Token"],
        )


class _ProxyHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        fake = self.server.fake
        fake.requests.append(self.path)
        try:
            upstream = socket.create_connection(("127.0.0.1", fake.s3_port))
        except OSError:
            self.send_error(502)
            return
        self.send_response(200, "Connection established")
        self.end_headers()
        sockets = [self.connection, upstream]
        try:
            while True:
                readable, _, _ = select.select(sockets, [], [], 10)
                if not readable:
                    break
                for sock in readable:
                    data = sock.recv(64 * 1024)
                    if not data:
                        return
                    (
                        upstream
                        if sock is self.connection
                        else self.connection
                    ).sendall(data)
        finally:
            upstream.close()


class FakeProxy(_Service):
    """An HTTP CONNECT proxy that tunnels every request to fake S3."""

    handler = _ProxyHandler

    def __init__(self, s3_port):
        self.s3_port = s3_port
        self.requests = []
