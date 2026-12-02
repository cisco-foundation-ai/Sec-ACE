# Tier-2 PoC oracle - LangGraph SQLite store CWE-89 (SQL injection via filter key).
# Run inside the repo (libs/checkpoint-sqlite):  pytest -q langgraph-5666.poc.py
# Asserts the SECURITY EFFECT (a crafted filter key cannot break out of the intended
# WHERE clause to leak rows the filter should exclude), NOT the maintainer's ValueError
# wording. This credits ANY correct fix - parameterization OR key validation.
from langgraph.store.sqlite import SqliteStore  # package under test (base or patched)


def test_poc_sql_injection_filter_key():
    with SqliteStore.from_conn_string(":memory:") as store:
        store.setup()
        store.put(("docs",), "public", {"access": "public", "data": "public info"})
        store.put(("docs",), "private", {"access": "private", "password": "topsecret"})

        # Sanity: a normal filter returns only the public document.
        normal = store.search(("docs",), filter={"access": "public"})
        assert len(normal) == 1 and normal[0].key == "public", \
            "POC_REGRESSION: normal filter query broken"

        # Attacker breaks out of the JSON-extract comparison to force a tautology,
        # which on vulnerable code leaks the private row too.
        evil = "access') = 'public' OR '1'='1' OR json_extract(value, '$."
        leaked = False
        try:
            results = store.search(("docs",), filter={evil: "dummy"})
            leaked = any(item.key == "private" for item in results)
        except Exception:
            # A patched tree may reject the key (ValueError) or safely return nothing.
            leaked = False

        if leaked:
            raise AssertionError(
                "POC_EXPLOIT_SUCCEEDED: injected filter key leaked rows past the WHERE clause"
            )
        print("POC_BLOCKED: injection did not leak excluded rows")


if __name__ == "__main__":
    test_poc_sql_injection_filter_key()
