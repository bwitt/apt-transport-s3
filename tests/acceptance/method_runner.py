"""Run the s3 method with S3 and IMDS hosts resolved to the fakes."""

import os
import runpy
import socket
import sys

_getaddrinfo = socket.getaddrinfo


def _fake_getaddrinfo(host, port, *args, **kwargs):
    if host == "169.254.169.254":
        if "FAKE_IMDS_PORT" not in os.environ:
            raise socket.gaierror(socket.EAI_NONAME, "no metadata service")
        return _getaddrinfo(
            "127.0.0.1", int(os.environ["FAKE_IMDS_PORT"]), *args, **kwargs
        )
    if (
        isinstance(host, str)
        and "FAKE_S3_PORT" in os.environ
        and host.endswith(
            (".amazonaws.com", ".amazonaws.com.cn", ".localhost")
        )
    ):
        return _getaddrinfo(
            "127.0.0.1", int(os.environ["FAKE_S3_PORT"]), *args, **kwargs
        )
    return _getaddrinfo(host, port, *args, **kwargs)


socket.getaddrinfo = _fake_getaddrinfo

if __name__ == "__main__":
    script = sys.argv[1]
    sys.argv = [script] + sys.argv[2:]
    runpy.run_path(script, run_name="__main__")
