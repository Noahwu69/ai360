"""End-to-end through the sandboxed classifier subprocess."""
import pytest

from m1_text_classification import ClassificationOutcome as O, TextClassifier


@pytest.fixture(scope="module")
def classifier():
    c = TextClassifier(timeout=1.0)
    # Warm up: the very first spawn pays interpreter/import cost and can fail closed.
    c.classify("warm up")
    yield c
    c.close()


def classify(classifier, text):
    # Process start-up can exceed the 1s budget on a cold or loaded CI runner.
    for _ in range(3):
        outcome = classifier.classify(text)
        if outcome not in (O.TIMEOUT, O.UNAVAILABLE):
            return outcome
    return outcome


@pytest.mark.parametrize("text,expected", [
    ("hello world", O.CLEAR),
    ("手机：13812345678", O.CONTACT_PHONE),
    ("我的电话是13812345678", O.CONTACT_PHONE),
    ("身份证 11010519491231002X", O.RESIDENT_ID_FIELD),
    ("AKIAIOSFODNN7EXAMPLE", O.CLOUD_API_KEY),
    # High-entropy synthetic body; a repeated-character body such as
    # "A" * 36 is a documentation placeholder, not a token.
    ("ghp_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8", O.GITHUB_PAT),
])
def test_classify(classifier, text, expected):
    assert classify(classifier, text) is expected
