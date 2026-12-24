from types import SimpleNamespace

from detection import DetectionResult
from detection.message_detector import MAX_EMBEDDED_URLS, MessageDetector


class RecordingURLDetector:
    def __init__(self):
        self.calls = []
        self.domains = SimpleNamespace(
            brands=SimpleNamespace(official_domains=[])
        )

    def analyse(self, url):
        self.calls.append(url)
        return DetectionResult("url", url, [], {"valid": True})


def test_message_detector_reports_links_beyond_analysis_limit():
    url_detector = RecordingURLDetector()
    detector = MessageDetector(url_detector=url_detector)
    detector.model = None

    links = [f"https://host{number}.example/login" for number in range(MAX_EMBEDDED_URLS + 1)]
    result = detector.analyse("Please review these links: " + " ".join(links))

    assert len(result.details["embedded_urls"]) == MAX_EMBEDDED_URLS + 1
    assert result.details["embedded_urls_analysed"] == MAX_EMBEDDED_URLS
    assert result.details["embedded_urls_omitted"] == 1
    assert len(url_detector.calls) == MAX_EMBEDDED_URLS
    assert any(signal.id == "embedded_url_analysis_truncated" for signal in result.signals)
