from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from .models import ClickedLinkRecord, SecurityAlert, ThreatSignature


class RealTimeScannerAPITests(APITestCase):
    def setUp(self):
        ThreatSignature.objects.create(
            indicator="phishing-bank-login.test",
            match_type="domain_suffix",
            threat_type="Phishing",
            severity="CRITICAL",
            source_feed="TestFeed",
            description="Known test phishing host.",
        )

    def test_safe_url_scan_logs_click_without_alert(self):
        res = self.client.post(
            reverse("scan-url"),
            {"url": "https://docs.djangoproject.com/en/5.1/", "client_source": "browser_extension"},
            format="json",
        )
        self.assertEqual(res.status_code, status.HTTP_201_CREATED)
        self.assertEqual(res.data["record"]["verdict"], "SAFE")
        self.assertFalse(res.data["should_block"])
        self.assertIsNone(res.data["alert"])
        self.assertEqual(ClickedLinkRecord.objects.count(), 1)

    def test_malicious_url_blocks_and_creates_alert(self):
        res = self.client.post(
            reverse("scan-url"),
            {"url": "https://phishing-bank-login.test/auth", "client_source": "browser_extension"},
            format="json",
        )
        self.assertEqual(res.status_code, status.HTTP_201_CREATED)
        self.assertEqual(res.data["record"]["verdict"], "MALICIOUS")
        self.assertTrue(res.data["should_block"])
        self.assertTrue(res.data["should_notify"])
        self.assertEqual(SecurityAlert.objects.count(), 1)
