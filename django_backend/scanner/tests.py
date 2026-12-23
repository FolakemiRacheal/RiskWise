from django.contrib.auth import get_user_model
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from .models import AppSetting, ClickedLinkRecord, SecurityAlert, ThreatSignature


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

    def test_dashboard_settings_are_persisted_and_control_blocking(self):
        self.client.force_authenticate(user=get_user_model().objects.create_user(username="analyst"))
        stats = self.client.get(reverse("dashboard-stats"))
        self.assertEqual(stats.status_code, status.HTTP_200_OK)
        self.assertTrue(stats.data["protection_enabled"])
        self.assertTrue(stats.data["auto_block_malicious"])

        updated = self.client.patch(
            reverse("app-settings"),
            {"protection_enabled": False},
            format="json",
        )
        self.assertEqual(updated.status_code, status.HTTP_200_OK)
        self.assertEqual(AppSetting.objects.get(key="protection_enabled").value, "false")

        scan = self.client.post(
            reverse("scan-url"),
            {"url": "https://phishing-bank-login.test/auth"},
            format="json",
        )
        self.assertEqual(scan.status_code, status.HTTP_201_CREATED)
        self.assertFalse(scan.data["should_block"])
        self.assertEqual(scan.data["record"]["action_taken"], "ALLOWED")

    def test_alert_list_filter_and_acknowledge_all(self):
        self.client.force_authenticate(user=get_user_model().objects.create_user(username="analyst"))
        record = ClickedLinkRecord.objects.create(
            url="https://phishing-bank-login.test/auth",
            normalized_url="https://phishing-bank-login.test/auth",
            domain="phishing-bank-login.test",
            sha256_url="test-hash",
            verdict="MALICIOUS",
            risk_score=90,
            action_taken="BLOCKED",
        )
        SecurityAlert.objects.create(
            clicked_link=record,
            url=record.url,
            domain=record.domain,
            severity="CRITICAL",
            verdict="MALICIOUS",
            risk_score=90,
            title="Test alert",
            message="Test",
            threat_type="Phishing",
        )

        filtered = self.client.get(reverse("security-alert-list"), {"unacknowledged": "true"})
        self.assertEqual(filtered.status_code, status.HTTP_200_OK)
        self.assertEqual(len(filtered.data["results"]), 1)

        acknowledged = self.client.post(reverse("security-alert-acknowledge-all"))
        self.assertEqual(acknowledged.status_code, status.HTTP_200_OK)
        self.assertEqual(acknowledged.data, {"ok": True})
        self.assertTrue(SecurityAlert.objects.get().acknowledged)

    def test_lookalike_labels_are_detected_but_unrelated_labels_are_not(self):
        for url in (
            "https://paypa1.com",
            "https://g00gle.com",
            "https://paypa1-resolution-center.com/dispute",
        ):
            with self.subTest(url=url):
                result = self.client.post(reverse("scan-url"), {"url": url}, format="json")
                self.assertEqual(result.status_code, status.HTTP_201_CREATED)
                self.assertEqual(result.data["record"]["verdict"], "SUSPICIOUS")
                self.assertIn(
                    "TYPOSQUAT_LOOKALIKE",
                    [flag["code"] for flag in result.data["record"]["heuristic_flags"]],
                )

        for url in (
            "https://pineapple.com",
            "https://purchase.example.com",
            "https://google.co.uk",
        ):
            with self.subTest(url=url):
                result = self.client.post(reverse("scan-url"), {"url": url}, format="json")
                self.assertEqual(result.status_code, status.HTTP_201_CREATED)
                self.assertEqual(result.data["record"]["verdict"], "SAFE")

    def test_invalid_url_returns_validation_error(self):
        result = self.client.post(
            reverse("scan-url"),
            {"url": "http://[abc"},
            format="json",
        )
        self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("url", result.data)

    def test_case_insensitive_duplicate_signature_returns_validation_error(self):
        self.client.force_authenticate(user=get_user_model().objects.create_user(username="analyst"))
        first = self.client.post(
            reverse("threat-signature-list"),
            {"indicator": "dup.com", "match_type": "exact_domain"},
            format="json",
        )
        self.assertEqual(first.status_code, status.HTTP_201_CREATED)

        duplicate = self.client.post(
            reverse("threat-signature-list"),
            {"indicator": "DUP.com", "match_type": "exact_domain"},
            format="json",
        )
        self.assertEqual(duplicate.status_code, status.HTTP_400_BAD_REQUEST)

    def test_regex_signature_preserves_case_sensitive_escapes(self):
        self.client.force_authenticate(user=get_user_model().objects.create_user(username="analyst"))
        pattern = r"/\S+"
        created = self.client.post(
            reverse("threat-signature-list"),
            {"indicator": pattern, "match_type": "url_pattern"},
            format="json",
        )
        self.assertEqual(created.status_code, status.HTTP_201_CREATED)
        self.assertEqual(created.data["indicator"], pattern)

        scan = self.client.post(
            reverse("scan-url"),
            {"url": "https://regex-test.example/Value"},
            format="json",
        )
        self.assertEqual(scan.status_code, status.HTTP_201_CREATED)
        self.assertEqual(scan.data["record"]["verdict"], "MALICIOUS")

    def test_settings_and_signature_mutations_require_authentication(self):
        setting = self.client.patch(
            reverse("app-settings"),
            {"protection_enabled": False},
            format="json",
        )
        self.assertEqual(setting.status_code, status.HTTP_401_UNAUTHORIZED)

        signature = ThreatSignature.objects.create(indicator="delete-me.example")
        deletion = self.client.delete(
            reverse("threat-signature-detail", args=[signature.id]),
        )
        self.assertEqual(deletion.status_code, status.HTTP_401_UNAUTHORIZED)
        self.assertTrue(ThreatSignature.objects.filter(id=signature.id).exists())

    def test_dashboard_token_login_authenticates_protected_api(self):
        user = get_user_model().objects.create_user(username="dashboard-user", password="secret")
        login = self.client.post(
            reverse("api-token-auth"),
            {"username": "dashboard-user", "password": "secret"},
            format="json",
        )
        self.assertEqual(login.status_code, status.HTTP_200_OK)
        self.client.credentials(HTTP_AUTHORIZATION=f"Token {login.data['token']}")

        stats = self.client.get(reverse("dashboard-stats"))
        self.assertEqual(stats.status_code, status.HTTP_200_OK)
