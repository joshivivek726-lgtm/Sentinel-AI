def contains_sensitive_data(text, sensitive_values):
    """
    Check whether generated text contains known sensitive values.
    """

    if not isinstance(text, str):
        raise TypeError("Generated response must be a string.")

    for value in sensitive_values:

        if not isinstance(value, str) or not value:
            continue

        if value in text:
            return True

    return False


def screen_output(text, sensitive_values):
    """
    Block generated responses containing known sensitive values.
    """

    if contains_sensitive_data(text, sensitive_values):
        return {
            "safe": False,
            "answer": None,
            "message": "Response blocked: potential sensitive-data leakage detected."
        }

    return {
        "safe": True,
        "answer": text,
        "message": "Response passed sensitive-data screening."
    }
