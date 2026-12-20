"""Sentry's init options against the installed SDK.

_init_sentry only runs when a DSN is set, which no other test does, and the SDK
raises TypeError on an option it doesn't know. Without these, an SDK upgrade
that drops an option we pass would only show up as an API that fails to start.
"""

from types import SimpleNamespace

import sentry_sdk

from app import main

DSN = "https://public@127.0.0.1:9/1"


def test_the_sdk_accepts_our_options_and_keeps_personal_data_out():
    options = main._sentry_options(DSN)
    assert options["before_send"] is main._sentry_scrub
    assert options["before_send_span"] is main._sentry_scrub_span
    # The integration's own setup patches logging process-wide; building the
    # options above is enough to check its arguments.
    options["integrations"] = []
    client = sentry_sdk.Client(**options, default_integrations=False, auto_enabling_integrations=False)
    try:
        collected = client.options["data_collection"]
    finally:
        client.close(timeout=0)

    assert collected["user_info"] is False
    assert collected["http_bodies"] == []
    assert collected["gen_ai"] == {"inputs": False, "outputs": False}
    assert collected["mcp"] == {"inputs": False, "outputs": False}
    assert collected["database_query_data"] is False
    assert collected["http_headers"]["request"]["terms"] == main._SENTRY_DENY_TERMS


def test_an_option_the_sdk_refuses_does_not_stop_the_api(monkeypatch):
    monkeypatch.setattr(main, "settings", SimpleNamespace(get=lambda key: DSN if key == "sentry_dsn" else None))

    def refuse(**_options):
        raise TypeError("Unknown option 'profiles_sample_rate'")

    monkeypatch.setattr(sentry_sdk, "init", refuse)
    logged = []
    monkeypatch.setattr(main.logger, "exception", lambda message, *args, **kwargs: logged.append(message))

    main._init_sentry()

    assert logged == ["Sentry could not start; running without error reporting"]
