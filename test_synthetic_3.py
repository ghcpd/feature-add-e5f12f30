"""Synthetic tests for digest auth qop value quoting regression.

When digest authentication is used, the qop (quality of protection) value
in the Authorization header must be enclosed in double quotes per the
established behavior that many servers and proxies depend on.

These tests verify that the Digest Authorization header correctly quotes
the qop value.
"""

import requests
from requests.auth import HTTPDigestAuth


class TestDigestAuthQopQuoting:
    """Tests that digest auth qop value is properly quoted in the
    Authorization header."""

    def test_qop_value_is_quoted_in_digest_header(self):
        """Build a digest header and verify the qop value is quoted.

        The qop parameter in the Digest Authorization header should be
        formatted as qop="auth" (with quotes), matching the format that
        servers and proxies expect.
        """
        auth = HTTPDigestAuth("user", "pass")
        auth.init_per_thread_state()
        auth._thread_local.chal = {
            "realm": "testrealm@host.com",
            "nonce": "dcd98b7102dd2f0e8b11d0f600bfb0c093",
            "qop": "auth",
            "algorithm": "MD5",
        }

        header = auth.build_digest_header("GET", "http://example.com/dir/index.html")

        assert header is not None
        # The qop value must be quoted: qop="auth"
        assert 'qop="auth"' in header, (
            f"Expected qop value to be quoted as 'qop=\"auth\"' "
            f"but got: {header}"
        )

    def test_qop_quoted_value_not_bare_token(self):
        """Verify qop is not emitted as a bare token (unquoted)."""
        auth = HTTPDigestAuth("testuser", "testpass")
        auth.init_per_thread_state()
        auth._thread_local.chal = {
            "realm": "example.com",
            "nonce": "abc123def456",
            "qop": "auth",
            "algorithm": "SHA-256",
        }

        header = auth.build_digest_header("POST", "https://example.com/api/data")

        assert header is not None
        # Check that the header does not contain unquoted qop=auth
        # followed by a comma (which would indicate bare token format)
        parts = header.split(", ")
        qop_parts = [p for p in parts if p.startswith("qop=")]
        assert len(qop_parts) == 1
        qop_part = qop_parts[0]
        # The value after qop= should start with a quote
        qop_value = qop_part.split("=", 1)[1]
        assert qop_value.startswith('"'), (
            f"Expected qop value to be quoted but got bare token: {qop_part}"
        )

    def test_digest_header_format_with_all_algorithms(self):
        """Test qop quoting across multiple digest algorithms."""
        algorithms = ["MD5", "SHA-256", "SHA-512"]

        for algo in algorithms:
            auth = HTTPDigestAuth("user", "pass")
            auth.init_per_thread_state()
            auth._thread_local.chal = {
                "realm": "realm",
                "nonce": "nonce123",
                "qop": "auth",
                "algorithm": algo,
            }

            header = auth.build_digest_header(
                "GET", "http://example.com/resource"
            )

            assert header is not None, f"Header should not be None for {algo}"
            assert 'qop="auth"' in header, (
                f"qop value should be quoted for algorithm {algo}, "
                f"got: {header}"
            )
