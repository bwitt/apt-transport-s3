import hashlib
import hmac
import json
import os
import socket
from unittest.mock import Mock

import pytest
from conftest import MODULE, FakeResponse, make_ssl_error, make_url_error


def test_wait_time_uses_exponential_backoff(s3):
    assert [s3.wait_time(value) for value in range(5)] == [0, 1, 3, 7, 15]


def test_resume_info_handles_missing_empty_and_non_regular_files(s3, tmp_path):
    empty = tmp_path / "empty"
    empty.touch()

    assert s3.resume_info(None) == (0, None)
    assert s3.resume_info(str(tmp_path / "missing")) == (0, None)
    assert s3.resume_info(str(empty)) == (0, None)
    assert s3.resume_info(str(tmp_path)) == (0, None)


def test_resume_info_returns_size_and_mtime_for_partial_file(s3, tmp_path):
    partial = tmp_path / "partial"
    partial.write_bytes(b"abc")
    os.utime(partial, (1234, 1234))

    assert s3.resume_info(str(partial)) == (3, 1234)


def test_credentials_initialises_metadata_urls(s3):
    credentials = s3.AWSCredentials("config")

    assert credentials.conf_file == "config"
    assert credentials.session_token_metadata == (
        "http://169.254.169.254/latest/api/token"
    )
    assert credentials.credentials_metadata == (
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
    )
    assert credentials.instance_metadata == (
        "http://169.254.169.254/latest/dynamic/instance-identity/document"
    )
    assert credentials.config == {}
    assert credentials.bucket_configs == {}
    assert credentials.bucket_settings == {}
    assert credentials.bucket_regions == {}


def test_settings_are_cached_per_bucket(credentials):
    get_settings = credentials._AWSCredentials__get_settings

    settings = get_settings("one")
    credentials.config["Region"] = "us-east-1"

    assert get_settings("one") is settings
    assert settings.region == "eu-west-1"
    assert get_settings("two").region == "us-east-1"


def test_settings_errors_are_retried(credentials, monkeypatch):
    settings = Mock()
    load_settings = Mock(
        side_effect=[Exception("metadata unavailable"), settings]
    )
    monkeypatch.setattr(
        credentials, "_AWSCredentials__load_settings", load_settings
    )
    get_settings = credentials._AWSCredentials__get_settings

    with pytest.raises(Exception, match="metadata unavailable"):
        get_settings("bucket")
    assert get_settings("bucket") is settings
    assert get_settings("bucket") is settings
    assert load_settings.call_count == 2


def test_imds_token_request_uses_put_and_closes_response(
    credentials, monkeypatch
):
    response = FakeResponse(body=b"token")
    urlopen = Mock(return_value=response)
    monkeypatch.setattr(MODULE.urllib.request, "urlopen", urlopen)

    credentials._AWSCredentials__imdsv2_ensure_token()

    assert credentials.session_token == b"token"
    assert response.closed
    request = urlopen.call_args.args[0]
    assert request.get_method() == "PUT"
    headers = {key.lower(): value for key, value in request.header_items()}
    assert headers["x-aws-ec2-metadata-token-ttl-seconds"] == 21600
    assert urlopen.call_args.args[1:] == (None, 10)


def test_imds_token_retries_timeout_and_closes_each_response(
    credentials, monkeypatch
):
    response = FakeResponse(body=b"token")
    urlopen = Mock(side_effect=[make_ssl_error("IMDSv2 timed out"), response])
    sleep = Mock()
    monkeypatch.setattr(MODULE.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(MODULE.time, "sleep", sleep)

    credentials._AWSCredentials__imdsv2_ensure_token()

    assert credentials.session_token == b"token"
    sleep.assert_called_once_with(1)


def test_imds_token_reraises_non_timeout_ssl_error(credentials, monkeypatch):
    error = make_ssl_error("certificate failure")
    monkeypatch.setattr(
        MODULE.urllib.request, "urlopen", Mock(side_effect=error)
    )

    with pytest.raises(type(error)) as raised:
        credentials._AWSCredentials__imdsv2_ensure_token()

    assert raised.value is error


def test_imds_token_exhausts_socket_timeouts(credentials, monkeypatch):
    monkeypatch.setattr(s3_module(credentials), "RETRIES", 2)
    monkeypatch.setattr(
        MODULE.urllib.request,
        "urlopen",
        Mock(side_effect=socket.timeout),
    )
    sleep = Mock()
    monkeypatch.setattr(MODULE.time, "sleep", sleep)

    with pytest.raises(Exception, match="session token request timed out"):
        credentials._AWSCredentials__imdsv2_ensure_token()

    assert [call.args[0] for call in sleep.call_args_list] == [1, 3]


@pytest.mark.parametrize(
    "error, message",
    [
        (make_url_error("no role"), "IMDSv2 URL error reason: no role"),
        (
            make_url_error(code=503, without_reason=True),
            "Server error code: 503",
        ),
    ],
)
def test_imds_token_formats_url_errors(
    credentials, monkeypatch, error, message
):
    monkeypatch.setattr(
        MODULE.urllib.request, "urlopen", Mock(side_effect=error)
    )

    with pytest.raises(Exception, match=message):
        credentials._AWSCredentials__imdsv2_ensure_token()


def test_get_role_requests_token_and_decodes_role(credentials, monkeypatch):
    response = FakeResponse(body=b"apt-role")
    urlopen = Mock(return_value=response)
    monkeypatch.setattr(MODULE.urllib.request, "urlopen", urlopen)
    ensure_token = Mock()
    monkeypatch.setattr(
        credentials, "_AWSCredentials__imdsv2_ensure_token", ensure_token
    )

    credentials._AWSCredentials__get_role()

    ensure_token.assert_called_once_with()
    assert credentials.iamrole == "apt-role"
    assert response.closed
    request = urlopen.call_args.args[0]
    headers = {key.lower(): value for key, value in request.header_items()}
    assert headers["x-aws-ec2-metadata-token"] is None


def test_get_role_reuses_existing_token(credentials, monkeypatch):
    credentials.session_token = b"token"
    response = FakeResponse(body=b"role")
    urlopen = Mock(return_value=response)
    ensure_token = Mock()
    monkeypatch.setattr(MODULE.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(
        credentials, "_AWSCredentials__imdsv2_ensure_token", ensure_token
    )

    credentials._AWSCredentials__get_role()

    ensure_token.assert_not_called()
    request = urlopen.call_args.args[0]
    headers = {key.lower(): value for key, value in request.header_items()}
    assert headers["x-aws-ec2-metadata-token"] == b"token"


@pytest.mark.parametrize(
    "errors, expected_message",
    [
        ([socket.timeout(), socket.timeout()], "GetRole request timed out"),
        ([make_url_error("offline")], "URL error reason: offline"),
        (
            [make_url_error(code=500, without_reason=True)],
            "Server error code: 500",
        ),
    ],
)
def test_get_role_handles_retry_errors(
    credentials, monkeypatch, errors, expected_message
):
    credentials.session_token = b"token"
    monkeypatch.setattr(s3_module(credentials), "RETRIES", len(errors))
    monkeypatch.setattr(
        MODULE.urllib.request, "urlopen", Mock(side_effect=errors)
    )
    monkeypatch.setattr(MODULE.time, "sleep", Mock())

    with pytest.raises(Exception, match=expected_message):
        credentials._AWSCredentials__get_role()


def test_get_role_retries_ssl_timeout(credentials, monkeypatch):
    credentials.session_token = b"token"
    response = FakeResponse(body=b"role")
    monkeypatch.setattr(
        MODULE.urllib.request,
        "urlopen",
        Mock(side_effect=[make_ssl_error("timed out"), response]),
    )
    sleep = Mock()
    monkeypatch.setattr(MODULE.time, "sleep", sleep)

    credentials._AWSCredentials__get_role()

    assert credentials.iamrole == "role"
    sleep.assert_called_once_with(1)


def test_get_role_reraises_other_ssl_errors(credentials, monkeypatch):
    credentials.session_token = b"token"
    error = make_ssl_error("bad certificate")
    monkeypatch.setattr(
        MODULE.urllib.request, "urlopen", Mock(side_effect=error)
    )

    with pytest.raises(type(error)) as raised:
        credentials._AWSCredentials__get_role()

    assert raised.value is error


def test_load_config_reads_existing_file(credentials, tmp_path):
    config = tmp_path / "s3auth.conf"
    config.write_text("AccessKeyId = key\n")
    credentials.conf_file = str(config)

    loaded = credentials._AWSCredentials__load_config()

    assert loaded["AccessKeyId"] == "key"


def test_load_config_rejects_missing_file(credentials, tmp_path):
    credentials.conf_file = str(tmp_path / "missing")

    with pytest.raises(Exception, match="doesn't exist"):
        credentials._AWSCredentials__load_config()


def test_request_json_loads_document_and_closes_response(
    credentials, monkeypatch
):
    credentials.session_token = b"token"
    response = FakeResponse(body=json.dumps({"region": "eu-west-2"}).encode())
    monkeypatch.setattr(
        MODULE.urllib.request, "urlopen", Mock(return_value=response)
    )

    result = credentials._AWSCredentials__request_json("http://metadata")

    assert result == {"region": "eu-west-2"}
    assert response.closed


def test_request_json_ensures_token(credentials, monkeypatch):
    response = FakeResponse(body=b"{}")
    ensure_token = Mock()
    monkeypatch.setattr(
        credentials, "_AWSCredentials__imdsv2_ensure_token", ensure_token
    )
    monkeypatch.setattr(
        MODULE.urllib.request, "urlopen", Mock(return_value=response)
    )

    assert credentials._AWSCredentials__request_json("http://metadata") == {}
    ensure_token.assert_called_once_with()


@pytest.mark.parametrize(
    "errors, expected_message",
    [
        ([socket.timeout(), socket.timeout()], "request for .* timed out"),
        ([make_url_error("offline")], "URL error reason: offline"),
        (
            [make_url_error(code=500, without_reason=True)],
            "Server error code: 500",
        ),
    ],
)
def test_request_json_handles_errors(
    credentials, monkeypatch, errors, expected_message
):
    credentials.session_token = b"token"
    monkeypatch.setattr(s3_module(credentials), "RETRIES", len(errors))
    monkeypatch.setattr(
        MODULE.urllib.request, "urlopen", Mock(side_effect=errors)
    )
    monkeypatch.setattr(MODULE.time, "sleep", Mock())

    with pytest.raises(Exception, match=expected_message):
        credentials._AWSCredentials__request_json("http://metadata")


def test_request_json_retries_and_reraises_ssl_errors(
    credentials, monkeypatch
):
    credentials.session_token = b"token"
    response = FakeResponse(body=b"{}")
    monkeypatch.setattr(
        MODULE.urllib.request,
        "urlopen",
        Mock(side_effect=[make_ssl_error("timed out"), response]),
    )
    sleep = Mock()
    monkeypatch.setattr(MODULE.time, "sleep", sleep)

    assert credentials._AWSCredentials__request_json("http://metadata") == {}
    sleep.assert_called_once_with(1)

    error = make_ssl_error("bad certificate")
    monkeypatch.setattr(
        MODULE.urllib.request, "urlopen", Mock(side_effect=error)
    )
    with pytest.raises(type(error)) as raised:
        credentials._AWSCredentials__request_json("http://metadata")
    assert raised.value is error


@pytest.mark.parametrize("configured", ["eu-central-1", "", None])
def test_get_region_prefers_config_or_falls_back_to_metadata(
    credentials, configured
):
    config = {}
    if configured is not None:
        config["Region"] = configured
    request_json = Mock(return_value={"region": "metadata-region"})
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.setattr(
        credentials, "_AWSCredentials__request_json", request_json
    )
    try:
        result = credentials._AWSCredentials__get_region(config)
    finally:
        monkeypatch.undo()

    if configured:
        assert result == configured
        request_json.assert_not_called()
    else:
        assert result == "metadata-region"
        request_json.assert_called_once_with(credentials.instance_metadata)


def test_get_region_uses_environment_and_caches_metadata_region(
    credentials, monkeypatch
):
    get_region = credentials._AWSCredentials__get_region
    request_json = Mock(return_value={"region": "metadata-region"})
    monkeypatch.setattr(
        credentials, "_AWSCredentials__request_json", request_json
    )
    monkeypatch.setenv("AWS_REGION", "ap-south-1")

    assert get_region({}) == "ap-south-1"
    monkeypatch.delenv("AWS_REGION")
    assert get_region({}) == "metadata-region"
    assert get_region({"Region": ""}) == "metadata-region"
    request_json.assert_called_once_with(credentials.instance_metadata)


def test_endpoint_selection(credentials):
    get_endpoint = credentials._AWSCredentials__get_endpoint_for_region

    assert get_endpoint(None, "eu-west-1") == "s3.eu-west-1.amazonaws.com"
    assert get_endpoint(None, "cn-north-1") == (
        "s3.cn-north-1.amazonaws.com.cn"
    )
    assert get_endpoint("objects.example.test", "eu-west-1") == (
        "objects.example.test"
    )


@pytest.mark.parametrize(
    "config, expected",
    [
        ({"PathStyle": "True"}, True),
        ({"PathStyle": "off"}, False),
        ({}, False),
    ],
)
def test_bool_configuration(s3, credentials, config, expected):
    result = credentials._AWSCredentials__get_bool(
        s3.ConfigObj(config), "PathStyle"
    )

    assert result is expected


def test_bool_configuration_rejects_non_boolean(s3, credentials):
    config = s3.ConfigObj({"PathStyle": "maybe"})

    with pytest.raises(ValueError):
        credentials._AWSCredentials__get_bool(config, "PathStyle")


def test_get_credentials_reads_complete_config(s3, tmp_path, monkeypatch):
    config = tmp_path / "s3auth.conf"
    config.write_text(
        "AccessKeyId = config-key\n"
        "SecretAccessKey = config-secret\n"
        "Token = config-token\n"
        "Region = us-east-2\n"
        "Endpoint = s3.example.test\n"
        "PathStyle = True\n"
    )
    request_json = Mock()
    monkeypatch.setattr(
        s3.AWSCredentials, "_AWSCredentials__request_json", request_json
    )
    credentials = s3.AWSCredentials(str(config))

    credentials.get_credentials()
    settings = credentials._AWSCredentials__get_settings("bucket")

    assert settings.access_key == "config-key"
    assert settings.secret_key == "config-secret"
    assert settings.token == "config-token"
    assert settings.region == "us-east-2"
    assert settings.endpoint == "s3.example.test"
    assert settings.path_style is True
    assert settings.anonymous is False
    request_json.assert_not_called()


def test_get_credentials_reads_bucket_sections(s3, tmp_path, monkeypatch):
    config = tmp_path / "s3auth.conf"
    config.write_text(
        "AccessKeyId = config-key\n"
        "SecretAccessKey = config-secret\n"
        "Region = us-east-2\n"
        "[other]\n"
        "AccessKeyId = other-key\n"
        "SecretAccessKey = other-secret\n"
        "Region = eu-west-2\n"
        "PathStyle = True\n"
        "[region-only]\n"
        "Region = eu-north-1\n"
        "[public]\n"
        "Anonymous = True\n"
    )
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "env-key")
    credentials = s3.AWSCredentials(str(config))

    credentials.get_credentials()
    get_settings = credentials._AWSCredentials__get_settings

    assert set(credentials.bucket_configs) == {
        "other",
        "region-only",
        "public",
    }
    default = get_settings("bucket")
    assert (default.access_key, default.region) == ("config-key", "us-east-2")
    assert default.path_style is False
    other = get_settings("other")
    assert (other.access_key, other.secret_key) == (
        "other-key",
        "other-secret",
    )
    assert (other.region, other.path_style) == ("eu-west-2", True)
    region_only = get_settings("region-only")
    assert (region_only.access_key, region_only.region) == (
        "config-key",
        "eu-north-1",
    )
    public = get_settings("public")
    assert public.anonymous is True
    assert public.access_key is None
    assert public.region == "us-east-2"


def test_bucket_section_keys_do_not_inherit_top_level_keys(credentials):
    credentials.bucket_configs["other"] = {"AccessKeyId": "other-key"}
    credentials.bucket_configs["signed"] = {
        "AccessKeyId": "signed-key",
        "SecretAccessKey": "signed-secret",
    }
    get_settings = credentials._AWSCredentials__get_settings

    with pytest.raises(Exception, match="SecretAccessKey required"):
        get_settings("other")
    signed = get_settings("signed")
    assert (signed.access_key, signed.secret_key) == (
        "signed-key",
        "signed-secret",
    )
    assert signed.token is None
    assert signed.region == "eu-west-1"


def test_bucket_section_without_keys_uses_environment(
    s3, tmp_path, monkeypatch
):
    config = tmp_path / "s3auth.conf"
    config.write_text("Region = us-east-2\n[bucket]\nPathStyle = True\n")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "env-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    credentials = s3.AWSCredentials(str(config))

    credentials.get_credentials()
    settings = credentials._AWSCredentials__get_settings("bucket")

    assert (settings.access_key, settings.secret_key) == (
        "env-key",
        "env-secret",
    )
    assert settings.path_style is True


def test_get_credentials_uses_environment(s3, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "env-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "env-token")
    monkeypatch.setenv("AWS_REGION", "ap-south-1")
    credentials = s3.AWSCredentials("/definitely/missing")

    credentials.get_credentials()
    settings = credentials._AWSCredentials__get_settings("bucket")

    assert settings.access_key == "env-key"
    assert settings.secret_key == "env-secret"
    assert settings.token == "env-token"
    assert settings.region == "ap-south-1"


def test_get_credentials_loads_region_from_metadata(s3, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "env-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    monkeypatch.delenv("AWS_REGION", raising=False)
    credentials = s3.AWSCredentials("/definitely/missing")
    request_json = Mock(return_value={"region": "metadata-region"})
    monkeypatch.setattr(
        credentials, "_AWSCredentials__request_json", request_json
    )

    credentials.get_credentials()
    settings = credentials._AWSCredentials__get_settings("bucket")

    assert settings.region == "metadata-region"
    assert settings.token is None


def test_get_credentials_skips_keys_when_anonymous(s3, tmp_path, monkeypatch):
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)
    monkeypatch.delenv("AWS_REGION", raising=False)
    config = tmp_path / "s3auth.conf"
    config.write_text("Region = us-east-2\nAnonymous = True\n")
    credentials = s3.AWSCredentials(str(config))
    get_role = Mock()
    request_json = Mock()
    monkeypatch.setattr(credentials, "_AWSCredentials__get_role", get_role)
    monkeypatch.setattr(
        credentials, "_AWSCredentials__request_json", request_json
    )

    credentials.get_credentials()
    settings = credentials._AWSCredentials__get_settings("bucket")

    assert settings.anonymous is True
    assert settings.access_key is None
    assert settings.region == "us-east-2"
    get_role.assert_not_called()
    request_json.assert_not_called()


def test_get_credentials_loads_role_credentials(s3, monkeypatch):
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    credentials = s3.AWSCredentials("/definitely/missing")
    get_role = Mock()

    def set_role():
        credentials.iamrole = "apt-role"

    get_role.side_effect = set_role
    request_json = Mock(
        return_value={
            "AccessKeyId": "role-key",
            "SecretAccessKey": "role-secret",
            "Token": "role-token",
        }
    )
    monkeypatch.setattr(credentials, "_AWSCredentials__get_role", get_role)
    monkeypatch.setattr(
        credentials, "_AWSCredentials__request_json", request_json
    )

    credentials.get_credentials()
    settings = credentials._AWSCredentials__get_settings("bucket")
    other = credentials._AWSCredentials__get_settings("other")

    get_role.assert_called_once_with()
    request_json.assert_called_once_with(
        credentials.credentials_metadata + "apt-role"
    )
    assert settings.access_key == "role-key"
    assert settings.secret_key == "role-secret"
    assert settings.token == "role-token"
    assert other.access_key == "role-key"


@pytest.mark.parametrize(
    "contents, message",
    [
        (
            "Region=eu-west-1\nAccessKeyId=''\nSecretAccessKey=secret\n",
            "AccessKeyId required",
        ),
        (
            "Region=eu-west-1\nAccessKeyId=key\nSecretAccessKey=''\n",
            "SecretAccessKey required",
        ),
    ],
)
def test_get_credentials_validates_required_values(
    s3, tmp_path, monkeypatch, contents, message
):
    config = tmp_path / "s3auth.conf"
    config.write_text(contents)
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)
    credentials = s3.AWSCredentials(str(config))
    credentials.get_credentials()

    with pytest.raises(Exception, match=message):
        credentials._AWSCredentials__get_settings("bucket")


def test_signature_key_uses_aws_hmac_chain(credentials):
    date = "20260101"

    result = credentials.getSignatureKey("secret-key", date, "s3", "eu-west-1")

    date_key = hmac.new(
        b"AWS4secret-key", date.encode(), hashlib.sha256
    ).digest()
    region_key = hmac.new(date_key, b"eu-west-1", hashlib.sha256).digest()
    service_key = hmac.new(region_key, b"s3", hashlib.sha256).digest()
    expected = hmac.new(service_key, b"aws4_request", hashlib.sha256).digest()
    assert result == expected


def s3_module(credentials):
    return MODULE
