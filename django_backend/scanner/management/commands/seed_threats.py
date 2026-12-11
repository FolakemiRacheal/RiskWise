import hashlib
from django.core.management.base import BaseCommand
from scanner.models import ThreatSignature

INITIAL_SIGNATURES = [
    ("login-microsoftonline-verify.com", "domain_suffix", "Credential Harvester", "CRITICAL", "OpenPhish", "M365 OAuth credential harvesting portal."),
    ("paypal-secure-verify-account.tk", "domain_suffix", "Phishing", "CRITICAL", "PhishTank", "Fake PayPal account verification form."),
    ("cdn-update-flashplayer.xyz", "domain_suffix", "Dropper / Payload", "CRITICAL", "URLhaus", "Trojanized runtime update installer."),
    ("github-security-alert-verify.com", "domain_suffix", "Credential Harvester", "CRITICAL", "RiskWise Intel", "Developer PAT & SSH key phishing campaign."),
    ("docusign-invoice-review.ml", "domain_suffix", "Phishing", "HIGH", "OpenPhish", "Spear-phishing invoice lure."),
    ("chase-online-banking-auth.ga", "domain_suffix", "Credential Harvester", "CRITICAL", "PhishTank", "Retail banking credential theft kit."),
    ("coinbase-wallet-recovery.cf", "domain_suffix", "Phishing", "CRITICAL", "CryptoScamDB", "Seed-phrase drainer portal."),
    ("185.220.101.4", "ip_address", "C2 / Botnet", "CRITICAL", "Feodo Tracker", "Known botnet C2 endpoint."),
    ("198.51.100.42", "ip_address", "Credential Harvester", "HIGH", "AbuseIPDB", "Raw IP host serving credential phishing."),
    ("wp-content/uploads/.*\\.exe$", "url_pattern", "Malware", "CRITICAL", "URLhaus", "Compromised WordPress directory serving PE executables."),
    ("evil-payload-dropper.test", "domain_suffix", "Malware", "CRITICAL", "RiskWise QA Feed", "Test malware signature for verification."),
    ("phishing-bank-login.test", "domain_suffix", "Phishing", "CRITICAL", "RiskWise QA Feed", "Test phishing signature for verification."),
]


class Command(BaseCommand):
    help = "Seed known security threat signatures into the RiskWise database."

    def handle(self, *args, **options):
        created_count = 0
        for indicator, match_type, threat_type, severity, feed, desc in INITIAL_SIGNATURES:
            sha = hashlib.sha256(indicator.lower().encode("utf-8")).hexdigest()
            _, created = ThreatSignature.objects.get_or_create(
                indicator=indicator.lower(),
                defaults={
                    "match_type": match_type,
                    "threat_type": threat_type,
                    "severity": severity,
                    "source_feed": feed,
                    "description": desc,
                    "sha256_hash": sha,
                },
            )
            if created:
                created_count += 1
        self.stdout.write(self.style.SUCCESS(f"Seeded {created_count} new threat signatures."))
