import email.utils
import hashlib
import os
import shutil
import subprocess
import sys
import textwrap

import pytest

from .conftest import RUNNER, S3_METHOD

pytestmark = [
    pytest.mark.acceptance,
    pytest.mark.skipif(
        not (shutil.which("apt-get") and shutil.which("dpkg-deb")),
        reason="apt-get and dpkg-deb are required",
    ),
]

PACKAGE = "hello-s3"
VERSION = "1.0+git~1"


def build_deb(workdir, name, version):
    root = os.path.join(workdir, name)
    os.makedirs(os.path.join(root, "DEBIAN"))
    os.makedirs(os.path.join(root, "usr", "share", "doc", name))
    with open(os.path.join(root, "DEBIAN", "control"), "w") as f:
        f.write(
            textwrap.dedent(
                f"""\
                Package: {name}
                Version: {version}
                Architecture: all
                Maintainer: Test <test@example.com>
                Description: apt-transport-s3 acceptance test package
                """
            )
        )
    readme = os.path.join(root, "usr", "share", "doc", name, "README")
    with open(readme, "w") as f:
        f.write("hello from s3\n")
    for directory, _, _ in os.walk(root):
        os.chmod(directory, 0o755)
    deb = os.path.join(workdir, f"{name}.deb")
    subprocess.run(
        ["dpkg-deb", "--root-owner-group", "-Zgzip", "--build", root, deb],
        check=True,
        capture_output=True,
    )
    with open(deb, "rb") as f:
        return f.read()


def build_repo(deb, prefix):
    filename = f"pool/main/h/{PACKAGE}/{PACKAGE}_{VERSION}_all.deb"
    packages = textwrap.dedent(
        f"""\
        Package: {PACKAGE}
        Version: {VERSION}
        Architecture: all
        Maintainer: Test <test@example.com>
        Filename: {filename}
        Size: {len(deb)}
        SHA256: {hashlib.sha256(deb).hexdigest()}
        Description: apt-transport-s3 acceptance test package

        """
    ).encode()
    index = "main/binary-amd64/Packages"
    release = textwrap.dedent(
        f"""\
        Origin: apt-transport-s3
        Label: apt-transport-s3
        Suite: stable
        Codename: stable
        Date: {email.utils.formatdate(usegmt=True)}
        Architectures: amd64
        Components: main
        SHA256:
         {hashlib.sha256(packages).hexdigest()} {len(packages)} {index}
        """
    ).encode()
    return {
        prefix + filename: deb,
        f"{prefix}dists/stable/{index}": packages,
        f"{prefix}dists/stable/Release": release,
    }


@pytest.fixture(scope="module")
def deb(tmp_path_factory):
    return build_deb(str(tmp_path_factory.mktemp("deb")), PACKAGE, VERSION)


class Apt:
    def __init__(self, harness, deb):
        self.harness = harness
        self.deb = deb
        self.root = harness.tmp / "root"
        for d in (
            "etc/apt/apt.conf.d",
            "etc/apt/preferences.d",
            "etc/apt/sources.list.d",
            "etc/apt/trusted.gpg.d",
            "var/lib/apt/lists/partial",
            "var/lib/dpkg",
            "var/cache/apt/archives/partial",
            "var/log/apt",
            "methods",
            "download",
        ):
            (self.root / d).mkdir(parents=True)
        (self.root / "var/lib/dpkg/status").touch()

    def config(self, s3_config, prefix=""):
        methods = self.root / "methods"
        system_methods = "/usr/lib/apt/methods"
        for name in os.listdir(system_methods):
            if name != "s3":
                (methods / name).symlink_to(os.path.join(system_methods, name))
        wrapper = methods / "s3"
        wrapper.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" -u "{RUNNER}" '
            f'"{S3_METHOD}" "{s3_config}"\n'
        )
        wrapper.chmod(0o755)

        (self.root / "etc/apt/sources.list").write_text(
            f"deb [trusted=yes] s3://apt-repo/{prefix} stable main\n"
        )
        conf = self.root / "apt.conf"
        conf.write_text(
            textwrap.dedent(
                f"""\
                Dir "{self.root}/";
                Dir::State::status "{self.root}/var/lib/dpkg/status";
                Dir::Bin::Methods "{self.root}/methods";
                APT::Architecture "amd64";
                APT::Architectures {{ "amd64"; }};
                APT::Sandbox::User "root";
                Acquire::Languages "none";
                Debug::NoLocking "true";
                """
            )
        )
        return str(conf)

    def run(self, conf, *args, tool="apt-get", **env):
        return subprocess.run(
            [tool, "-q", *args],
            env=self.harness.env(APT_CONFIG=conf, **env),
            cwd=self.root / "download",
            capture_output=True,
            text=True,
            timeout=300,
        )

    def publish(self, prefix=""):
        for key, data in build_repo(self.deb, prefix).items():
            self.harness.s3.put("apt-repo", key, data)

    def update(self, conf, **env):
        update = self.run(conf, "update", **env)
        output = update.stdout + update.stderr
        assert update.returncode == 0, output
        assert "W:" not in output
        assert "E:" not in output

    def update_and_download(self, conf):
        self.update(conf)

        policy = self.run(conf, "policy", PACKAGE, tool="apt-cache")
        assert f"Candidate: {VERSION}" in policy.stdout

        download = self.run(conf, "download", PACKAGE)
        assert download.returncode == 0, download.stdout + download.stderr
        debs = list((self.root / "download").iterdir())
        assert len(debs) == 1, debs
        assert debs[0].read_bytes() == self.deb


@pytest.fixture
def apt(harness, deb):
    return Apt(harness, deb)


def test_update_and_download_with_custom_endpoint(harness, apt):
    apt.publish()
    conf = apt.config(
        harness.static_config(
            Region="us-east-1", Endpoint=harness.endpoint, PathStyle="True"
        )
    )

    apt.update_and_download(conf)

    paths = [r["path"] for r in harness.s3.gets()]
    assert "/apt-repo/dists/stable/Release" in paths
    assert "/apt-repo/dists/stable/main/binary-amd64/Packages" in paths


def test_update_and_download_from_aws_with_prefix(harness, apt):
    apt.publish("repo/")
    conf = apt.config(
        harness.static_config(Region="us-east-1"), prefix="repo/"
    )

    apt.update_and_download(conf)

    assert {r["host"] for r in harness.s3.gets()} == {
        "apt-repo.s3.us-east-1.amazonaws.com"
    }


def test_update_with_instance_metadata_credentials(harness, apt, fake_imds):
    apt.publish()
    conf = apt.config(harness.write_config(""))

    apt.update(conf, FAKE_IMDS_PORT=str(fake_imds.port))


def test_update_reports_missing_repository(harness, apt):
    conf = apt.config(harness.static_config(Region="us-east-1"))

    update = apt.run(conf, "update")

    output = update.stdout + update.stderr
    assert "404" in output
    assert "NoSuchKey" in output
