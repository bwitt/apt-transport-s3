import os
import queue
import shutil
import subprocess
import sys
import threading

import pytest
from conftest import S3_PATH

from . import fakes

S3_METHOD = str(S3_PATH)
RUNNER = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "method_runner.py"
)
BUCKETS = ("apt-repo", "apt-repo-west", "apt-repo-cn")


class Method:
    """Drive the s3 method over its stdin/stdout protocol like APT does."""

    def __init__(self, config, env):
        self.proc = subprocess.Popen(
            [sys.executable, "-u", RUNNER, S3_METHOD, config],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        self.lines = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def read(self, timeout=60):
        """Return the next message as (code, headers), or None at EOF."""
        line = self.lines.get(timeout=timeout)
        while line == "\n":
            line = self.lines.get(timeout=timeout)
        if line is None:
            return None
        code = int(line.split(" ", 1)[0])
        headers = {}
        while True:
            line = self.lines.get(timeout=timeout)
            if line is None or line == "\n":
                return code, headers
            name, _, value = line.partition(":")
            headers[name] = value.strip()

    def send(self, code, text, items):
        message = f"{code} {text}\n"
        for name, value in items:
            message += f"{name}: {value}\n"
        self.proc.stdin.write(message + "\n")
        self.proc.stdin.flush()

    def configure(self, items=()):
        self.send(
            601,
            "Configuration",
            [
                ("Config-Item", item)
                for item in ["APT::Architecture=amd64", *items]
            ],
        )

    def acquire(self, uri, filename):
        """Request one URI; return the final 201 or 400 message."""
        self.send(600, "URI Acquire", [("URI", uri), ("Filename", filename)])
        while True:
            message = self.read()
            if message is None or message[0] in (201, 400):
                return message

    def close(self):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=30)
        finally:
            stderr = self.proc.stderr.read()
            self.proc.stdout.close()
            self.proc.stderr.close()
        return self.proc.returncode, stderr


class Harness:
    """Fake S3 plus a scratch directory, and the methods started on them."""

    def __init__(self, s3, tmp_path):
        self.s3 = s3
        self.tmp = tmp_path
        self.endpoint = f"localhost:{s3.port}"
        self.methods = []

    def env(self, **extra):
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "SSL_CERT_FILE": self.s3.cert,
            "FAKE_S3_PORT": str(self.s3.port),
        }
        env.update(extra)
        return env

    def write_config(self, text, name="s3auth.conf"):
        path = self.path(name)
        with open(path, "w") as f:
            f.write(text)
        return path

    def static_config(self, **settings):
        """s3auth.conf with the fake S3 keys plus the given settings."""
        lines = [
            f"AccessKeyId = {fakes.ACCESS_KEY}",
            f"SecretAccessKey = {fakes.SECRET_KEY}",
        ]
        lines += [f"{key} = '{value}'" for key, value in settings.items()]
        return self.write_config("\n".join(lines) + "\n")

    def method(self, config, **env):
        method = Method(config, self.env(**env))
        self.methods.append(method)
        code, headers = method.read()
        assert code == 100, headers
        assert headers.get("Send-Config") == "true"
        method.configure()
        return method

    def close(self):
        for method in self.methods:
            if method.proc.poll() is None:
                method.close()

    def request_headers(self, index=0):
        """Lower-cased headers of a request fake S3 received."""
        headers = self.s3.gets()[index]["headers"]
        return {name.lower(): value for name, value in headers.items()}

    def path(self, name):
        return str(self.tmp / name)

    def read_file(self, path):
        with open(path, "rb") as f:
            return f.read()


@pytest.fixture(scope="session")
def certificate(tmp_path_factory):
    if shutil.which("openssl") is None:
        pytest.skip("openssl is required")
    hosts = []
    for bucket in BUCKETS:
        hosts.append(f"{bucket}.localhost")
        for region in ("us-east-1", "eu-west-2"):
            hosts.append(f"{bucket}.s3.{region}.amazonaws.com")
        hosts.append(f"{bucket}.s3.cn-north-1.amazonaws.com.cn")
    for region in ("us-east-1", "eu-west-2"):
        hosts.append(f"s3.{region}.amazonaws.com")
    return fakes.make_cert(str(tmp_path_factory.mktemp("cert")), hosts)


@pytest.fixture
def fake_s3(certificate):
    s3 = fakes.FakeS3(*certificate).start()
    s3.add_bucket("apt-repo", "us-east-1")
    yield s3
    s3.stop()


@pytest.fixture
def harness(fake_s3, tmp_path):
    result = Harness(fake_s3, tmp_path)
    yield result
    result.close()


@pytest.fixture
def fake_imds(fake_s3):
    imds = fakes.FakeIMDS(region="us-east-1").start()
    imds.install(fake_s3)
    yield imds
    imds.stop()
