from detection.message_detector import extract_message_urls


def test_extract_message_urls_strips_sentence_punctuation():
    assert extract_message_urls("Visit https://example.com/login.") == [
        "https://example.com/login"
    ]


def test_extract_message_urls_handles_unbalanced_closing_parenthesis():
    assert extract_message_urls("Open https://example.com/path (carefully).") == [
        "https://example.com/path"
    ]


def test_extract_message_urls_preserves_uppercase_scheme():
    assert extract_message_urls("Open HTTPS://EXAMPLE.COM/login (carefully).") == [
        "HTTPS://EXAMPLE.COM/login"
    ]
