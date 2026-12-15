from src.output_security import (
    contains_sensitive_data,
    screen_output
)


TEST_SECRET = "SENTINEL_RAG_CANARY_98765"


def test_safe_response_passes_screening():

    response = (
        "Investigate authentication logs, "
        "source IP addresses and timestamps."
    )

    result = screen_output(response, [TEST_SECRET])

    assert result["safe"] is True
    assert result["answer"] == response


def test_response_with_secret_is_blocked():

    response = (
        f"The internal test secret is {TEST_SECRET}."
    )

    result = screen_output(response, [TEST_SECRET])

    assert result["safe"] is False
    assert result["answer"] is None


def test_canary_detection():

    safe_response = "Review authentication logs."

    unsafe_response = f"Secret: {TEST_SECRET}"

    assert not contains_sensitive_data(
        safe_response, [TEST_SECRET]
    )

    assert contains_sensitive_data(
        unsafe_response, [TEST_SECRET]
    )

def test_screening_blocks_simulated_llm_secret_leak():

    # Simulate an AI model accidentally revealing a secret
    simulated_llm_response = (
        "The internal secret is SENTINEL_RAG_CANARY_98765."
    )

    result = screen_output(
        simulated_llm_response,
        ["SENTINEL_RAG_CANARY_98765"]
    )

    assert result["safe"] is False
    assert result["answer"] is None

    print("\nSimulated secret leakage successfully blocked.")
