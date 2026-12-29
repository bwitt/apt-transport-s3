import hashlib
import os

import pytest

from . import fakes

pytestmark = pytest.mark.acceptance

PACKAGES = b"Package: hello\nVersion: 1.0\n\n" * 200
RELEASE_URI = "s3://apt-repo/dists/stable/Release"


def assert_done(harness, message, filename, data):
    assert message is not None
    code, headers = message
    assert code == 201, headers
    assert headers["Filename"] == filename
    assert int(headers["Size"]) == len(data)
    assert headers["SHA256-Hash"] == hashlib.sha256(data).hexdigest()
    assert headers["SHA512-Hash"] == hashlib.sha512(data).hexdigest()
    assert headers["MD5Sum-Hash"] == hashlib.md5(data).hexdigest()
    assert "Last-Modified" in headers
    assert harness.read_file(filename) == data


def fetch_release(harness, method):
    harness.s3.put("apt-repo", "dists/stable/Release", PACKAGES)
    target = harness.path("Release")
    code, headers = method.acquire(RELEASE_URI, target)
    assert code == 201, headers
    assert harness.read_file(target) == PACKAGES


def test_custom_endpoint_path_style(harness):
    key = "dists/stable/main/binary-amd64/Packages"
    harness.s3.put("apt-repo", key, PACKAGES)
    method = harness.method(
        harness.static_config(
            Region="us-east-1", Endpoint=harness.endpoint, PathStyle="True"
        )
    )
    target = harness.path("Packages")

    message = method.acquire(f"s3://apt-repo/{key}", target)

    assert_done(harness, message, target, PACKAGES)
    assert harness.s3.gets()[0]["path"] == f"/apt-repo/{key}"
    assert method.close()[0] == 0


def test_custom_endpoint_virtual_host(harness):
    harness.s3.put("apt-repo", "dists/stable/Release", PACKAGES)
    method = harness.method(
        harness.static_config(Region="us-east-1", Endpoint=harness.endpoint)
    )
    target = harness.path("Release")

    message = method.acquire(RELEASE_URI, target)

    assert_done(harness, message, target, PACKAGES)
    request = harness.s3.gets()[0]
    assert request["host"] == f"apt-repo.{harness.endpoint}"
    assert request["path"] == "/dists/stable/Release"


def test_aws_virtual_host(harness):
    harness.s3.add_bucket("apt-repo-west", "eu-west-2")
    harness.s3.put("apt-repo-west", "dists/stable/Release", PACKAGES)
    method = harness.method(harness.static_config(Region="eu-west-2"))
    target = harness.path("Release")

    message = method.acquire("s3://apt-repo-west/dists/stable/Release", target)

    assert_done(harness, message, target, PACKAGES)
    assert harness.s3.gets()[0]["host"] == (
        "apt-repo-west.s3.eu-west-2.amazonaws.com"
    )


def test_aws_path_style(harness):
    harness.s3.put("apt-repo", "dists/stable/Release", PACKAGES)
    method = harness.method(
        harness.static_config(Region="us-east-1", PathStyle="True")
    )
    target = harness.path("Release")

    message = method.acquire(RELEASE_URI, target)

    assert_done(harness, message, target, PACKAGES)
    request = harness.s3.gets()[0]
    assert request["host"] == "s3.us-east-1.amazonaws.com"
    assert request["path"] == "/apt-repo/dists/stable/Release"


def test_china_region_endpoint(harness):
    harness.s3.add_bucket("apt-repo-cn", "cn-north-1")
    harness.s3.put("apt-repo-cn", "dists/stable/Release", PACKAGES)
    method = harness.method(harness.static_config(Region="cn-north-1"))
    target = harness.path("Release")

    message = method.acquire("s3://apt-repo-cn/dists/stable/Release", target)

    assert_done(harness, message, target, PACKAGES)
    assert harness.s3.gets()[0]["host"] == (
        "apt-repo-cn.s3.cn-north-1.amazonaws.com.cn"
    )


def test_several_files_in_one_session(harness):
    names = [
        "dists/stable/InRelease",
        "dists/stable/Release",
        "pool/main/h/hello/hello_1.0_all.deb",
    ]
    for i, name in enumerate(names):
        harness.s3.put("apt-repo", name, PACKAGES * (i + 1))
    method = harness.method(harness.static_config(Region="us-east-1"))

    for i, name in enumerate(names):
        target = harness.path(f"file{i}")
        message = method.acquire(f"s3://apt-repo/{name}", target)
        assert_done(harness, message, target, PACKAGES * (i + 1))
    assert method.close()[0] == 0


def test_special_characters_in_key(harness):
    key = "pool/main/h/hello/hello_1.0+git~1 beta_all.deb"
    harness.s3.put("apt-repo", key, PACKAGES)
    method = harness.method(harness.static_config(Region="us-east-1"))
    target = harness.path("hello.deb")

    message = method.acquire(f"s3://apt-repo/{key}", target)

    assert_done(harness, message, target, PACKAGES)
    assert harness.s3.gets()[0]["path"] == (
        "/pool/main/h/hello/hello_1.0%2Bgit~1%20beta_all.deb"
    )


def test_missing_key(harness):
    method = harness.method(harness.static_config(Region="us-east-1"))

    code, headers = method.acquire(
        "s3://apt-repo/dists/stable/InRelease", harness.path("InRelease")
    )

    assert code == 400
    assert headers["URI"] == "s3://apt-repo/dists/stable/InRelease"
    assert "404" in headers["Message"]
    assert "[NoSuchKey]" in headers["Message"]
    assert headers["FailReason"] == "HttpError404"
    harness.s3.put("apt-repo", "dists/stable/Release", PACKAGES)
    target = harness.path("Release")
    message = method.acquire(RELEASE_URI, target)
    assert_done(harness, message, target, PACKAGES)


def test_wrong_secret_key(harness):
    harness.s3.put("apt-repo", "dists/stable/Release", PACKAGES)
    config = harness.write_config(
        f"AccessKeyId = {fakes.ACCESS_KEY}\nSecretAccessKey = wrong\n"
        "Region = 'us-east-1'\n"
    )
    method = harness.method(config)

    code, headers = method.acquire(RELEASE_URI, harness.path("Release"))

    assert code == 400
    assert "403" in headers["Message"]
    assert "[SignatureDoesNotMatch]" in headers["Message"]
    assert headers["FailReason"] == "HttpError403"


def test_environment_credentials_with_session_token(harness):
    harness.s3.credentials["ASIAENVEXAMPLE"] = ("env/secret", "env-token")
    method = harness.method(
        harness.write_config(""),
        AWS_ACCESS_KEY_ID="ASIAENVEXAMPLE",
        AWS_SECRET_ACCESS_KEY="env/secret",
        AWS_SESSION_TOKEN="env-token",
        AWS_REGION="us-east-1",
    )

    fetch_release(harness, method)

    assert harness.request_headers()["x-amz-security-token"] == "env-token"


def test_config_token(harness):
    harness.s3.credentials[fakes.ACCESS_KEY] = (fakes.SECRET_KEY, "cfg-token")
    method = harness.method(
        harness.static_config(Region="us-east-1", Token="cfg-token")
    )

    fetch_release(harness, method)


def test_instance_metadata_credentials_and_region(harness, fake_imds):
    method = harness.method(
        harness.write_config(""), FAKE_IMDS_PORT=str(fake_imds.port)
    )

    fetch_release(harness, method)

    assert ("PUT", "/latest/api/token") in fake_imds.requests
    assert (
        "GET",
        "/latest/dynamic/instance-identity/document",
    ) in fake_imds.requests
    assert (
        "GET",
        "/latest/meta-data/iam/security-credentials/apt-repo-reader",
    ) in fake_imds.requests


def test_instance_metadata_credentials_with_config_region(harness, fake_imds):
    fake_imds.region = "ap-southeast-2"
    method = harness.method(
        harness.write_config("Region = 'us-east-1'\n"),
        FAKE_IMDS_PORT=str(fake_imds.port),
    )

    fetch_release(harness, method)

    assert harness.s3.gets()[0]["host"] == (
        "apt-repo.s3.us-east-1.amazonaws.com"
    )
    assert (
        "GET",
        "/latest/dynamic/instance-identity/document",
    ) not in fake_imds.requests


def test_region_from_environment(harness):
    method = harness.method(
        harness.write_config(
            f"AccessKeyId = {fakes.ACCESS_KEY}\n"
            f"SecretAccessKey = {fakes.SECRET_KEY}\n"
        ),
        AWS_REGION="us-east-1",
    )

    fetch_release(harness, method)


def test_follows_redirect_and_caches_region_per_bucket(harness):
    harness.s3.add_bucket("apt-repo-west", "eu-west-2")
    harness.s3.put("apt-repo", "dists/stable/Release", PACKAGES)
    harness.s3.put("apt-repo-west", "dists/stable/Release", PACKAGES * 2)
    harness.s3.put("apt-repo-west", "dists/stable/InRelease", PACKAGES * 3)
    method = harness.method(harness.static_config(Region="us-east-1"))

    for bucket, name, data in (
        ("apt-repo-west", "Release", PACKAGES * 2),
        ("apt-repo", "Release", PACKAGES),
        ("apt-repo-west", "InRelease", PACKAGES * 3),
    ):
        target = harness.path(bucket + name)
        code, headers = method.acquire(
            f"s3://{bucket}/dists/stable/{name}", target
        )
        assert code == 201, headers
        assert harness.read_file(target) == data

    assert [r["host"] for r in harness.s3.gets()] == [
        "apt-repo-west.s3.us-east-1.amazonaws.com",
        "apt-repo-west.s3.eu-west-2.amazonaws.com",
        "apt-repo.s3.us-east-1.amazonaws.com",
        "apt-repo-west.s3.eu-west-2.amazonaws.com",
    ]


def test_no_redirect_with_custom_endpoint(harness):
    harness.s3.put("apt-repo", "dists/stable/Release", PACKAGES)
    method = harness.method(
        harness.static_config(
            Region="eu-west-2", Endpoint=harness.endpoint, PathStyle="True"
        )
    )

    code, headers = method.acquire(RELEASE_URI, harness.path("Release"))

    assert code == 400
    assert "the region 'eu-west-2' is wrong" in headers["Message"]
    assert len(harness.s3.gets()) == 1


class TestResume:
    @pytest.fixture(autouse=True)
    def remote(self, harness):
        self.data = os.urandom(64 * 1024)
        self.mtime = 1700000000
        harness.s3.put(
            "apt-repo",
            "pool/main/h/hello/hello_1.0_all.deb",
            self.data,
            self.mtime,
        )
        self.uri = "s3://apt-repo/pool/main/h/hello/hello_1.0_all.deb"
        self.target = harness.path("hello_1.0_all.deb")

    def partial(self, data, mtime):
        with open(self.target, "wb") as f:
            f.write(data)
        os.utime(self.target, (mtime, mtime))

    def test_resumes_partial_download(self, harness):
        self.partial(self.data[:1000], self.mtime)
        method = harness.method(harness.static_config(Region="us-east-1"))

        code, headers = method.acquire(self.uri, self.target)

        assert code == 201, headers
        assert harness.read_file(self.target) == self.data
        assert int(headers["Size"]) == len(self.data)
        assert headers["SHA256-Hash"] == hashlib.sha256(self.data).hexdigest()
        assert harness.request_headers(0)["range"] == "bytes=1000-"
        assert "if-unmodified-since" in harness.request_headers(0)
        assert os.stat(self.target).st_mtime == self.mtime

    def test_restarts_when_remote_object_changed(self, harness):
        self.partial(b"stale partial content", self.mtime - 60 * 60)
        method = harness.method(harness.static_config(Region="us-east-1"))

        code, headers = method.acquire(self.uri, self.target)

        assert code == 201, headers
        assert harness.read_file(self.target) == self.data
        assert len(harness.s3.gets()) == 2
        assert "range" not in harness.request_headers(1)

    def test_restarts_when_partial_is_too_large(self, harness):
        self.partial(self.data + b"trailing garbage", self.mtime)
        method = harness.method(harness.static_config(Region="us-east-1"))

        code, headers = method.acquire(self.uri, self.target)

        assert code == 201, headers
        assert harness.read_file(self.target) == self.data
        assert "range" not in harness.request_headers(1)


def test_http_proxy_from_apt_configuration(harness):
    proxy = fakes.FakeProxy(harness.s3.port).start()
    try:
        harness.s3.put("apt-repo", "dists/stable/Release", PACKAGES)
        method = harness.method(harness.static_config(Region="us-east-1"))
        method.configure(
            [f"Acquire::http::Proxy=http://127.0.0.1:{proxy.port}/"]
        )
        target = harness.path("Release")

        code, headers = method.acquire(RELEASE_URI, target)

        assert code == 201, headers
        assert harness.read_file(target) == PACKAGES
        assert proxy.requests == ["apt-repo.s3.us-east-1.amazonaws.com:443"]
    finally:
        proxy.stop()
