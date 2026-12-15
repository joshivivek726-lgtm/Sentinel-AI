from src.rag_llm import is_relevant


def test_relevant_document_is_accepted():
    results = {
        "distances": [[0.4624]]
    }

    assert is_relevant(results) is True


def test_irrelevant_document_is_rejected():
    results = {
        "distances": [[1.9767]]
    }

    assert is_relevant(results) is False


def test_empty_results_are_rejected():
    results = {
        "distances": [[]]
    }

    assert is_relevant(results) is False


def test_best_result_controls_relevance():
    results = {
        "distances": [[0.4624, 1.5, 1.9]]
    }

    assert is_relevant(results) is True
