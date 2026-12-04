"""A test must not reach a live model provider by accident.

The guard lives in ``conftest._refuse_live_model_calls`` and blocks the hostname
lookup for a provider, which is what every HTTP client does first. These tests
assert the guard is actually installed: without them a rename of the fixture
would silently restore the ability to call a live model from a unit test.
"""

import socket

import pytest

from tests.conftest import LIVE_MODEL_HOSTS


class TestProviderEgress:
    def test_a_provider_call_is_refused(self):
        with pytest.raises(RuntimeError, match="live model provider"):
            socket.getaddrinfo("api.openai.com", 443)

    def test_the_refusal_names_the_opt_out(self):
        with pytest.raises(RuntimeError, match="live_llm"):
            socket.getaddrinfo("openrouter.ai", 443)

    def test_every_known_provider_is_covered(self):
        for host in LIVE_MODEL_HOSTS:
            with pytest.raises(RuntimeError, match="live model provider"):
                socket.getaddrinfo(host, 443)

    def test_a_trailing_dot_is_not_an_escape(self):
        with pytest.raises(RuntimeError, match="live model provider"):
            socket.getaddrinfo("api.anthropic.com.", 443)

    def test_a_byte_hostname_is_not_an_escape(self):
        with pytest.raises(RuntimeError, match="live model provider"):
            socket.getaddrinfo(b"api.openai.com", 443)


class TestLocalTrafficIsUntouched:
    def test_loopback_still_resolves(self):
        assert socket.getaddrinfo("127.0.0.1", 80)

    def test_a_localhost_name_still_resolves(self):
        assert socket.getaddrinfo("localhost", 80)
