"""Synthetic static-analysis fixture; do not invoke the function."""

def review_fixture(text):
    # An intentionally flagged API reference for offline review only.
    return eval(text)
