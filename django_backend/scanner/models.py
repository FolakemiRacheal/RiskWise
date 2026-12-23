from django.db import models


class AppSetting(models.Model):
    key = models.CharField(max_length=64, unique=True)
    value = models.CharField(max_length=512)

    def __str__(self) -> str:
        return self.key


class ThreatSignature(models.Model):
    MATCH_TYPE_CHOICES = [
        ("exact_domain", "Exact Domain"),
        ("domain_suffix", "Domain Suffix"),
        ("url_pattern", "URL Regex Pattern"),
        ("ip_address", "IP Address"),
        ("sha256_hash", "SHA-256 URL Hash"),
    ]

    THREAT_TYPE_CHOICES = [
        ("Phishing", "Phishing"),
        ("Malware", "Malware"),
        ("Credential Harvester", "Credential Harvester"),
        ("Typosquatting", "Typosquatting"),
        ("C2 / Botnet", "C2 / Botnet"),
        ("Cryptojacking", "Cryptojacking"),
        ("Dropper / Payload", "Dropper / Payload"),
    ]

    SEVERITY_CHOICES = [
        ("CRITICAL", "Critical"),
        ("HIGH", "High"),
        ("MEDIUM", "Medium"),
        ("LOW", "Low"),
    ]

    indicator = models.CharField(max_length=512, unique=True, db_index=True)
    match_type = models.CharField(max_length=32, choices=MATCH_TYPE_CHOICES, default="domain_suffix")
    threat_type = models.CharField(max_length=64, choices=THREAT_TYPE_CHOICES, default="Phishing")
    severity = models.CharField(max_length=16, choices=SEVERITY_CHOICES, default="HIGH")
    source_feed = models.CharField(max_length=128, default="Custom Feed")
    description = models.TextField(blank=True, default="")
    sha256_hash = models.CharField(max_length=64, blank=True, null=True, db_index=True)
    is_active = models.BooleanField(default=True, db_index=True)
    hit_count = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.indicator} ({self.threat_type} - {self.severity})"


class ClickedLinkRecord(models.Model):
    VERDICT_CHOICES = [
        ("SAFE", "Safe"),
        ("SUSPICIOUS", "Suspicious"),
        ("MALICIOUS", "Malicious"),
    ]

    ACTION_CHOICES = [
        ("ALLOWED", "Allowed"),
        ("WARNED", "Warned"),
        ("BLOCKED", "Blocked"),
        ("OVERRIDDEN", "User Overridden"),
    ]

    url = models.TextField()
    normalized_url = models.TextField()
    domain = models.CharField(max_length=255, db_index=True)
    sha256_url = models.CharField(max_length=64, db_index=True)
    source_page_url = models.TextField(blank=True, default="")
    anchor_text = models.CharField(max_length=512, blank=True, default="")
    client_source = models.CharField(max_length=64, default="browser_extension")
    verdict = models.CharField(max_length=16, choices=VERDICT_CHOICES, db_index=True)
    risk_score = models.PositiveSmallIntegerField(default=0)
    action_taken = models.CharField(max_length=16, choices=ACTION_CHOICES, default="ALLOWED")
    matched_threats = models.JSONField(default=list)
    heuristic_flags = models.JSONField(default=list)
    scan_duration_ms = models.FloatField(default=0.0)
    clicked_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-clicked_at"]

    def __str__(self) -> str:
        return f"[{self.verdict}] {self.domain} ({self.risk_score})"


class SecurityAlert(models.Model):
    clicked_link = models.OneToOneField(
        ClickedLinkRecord,
        on_delete=models.CASCADE,
        related_name="alert",
    )
    url = models.TextField()
    domain = models.CharField(max_length=255)
    severity = models.CharField(max_length=16)
    verdict = models.CharField(max_length=16)
    risk_score = models.PositiveSmallIntegerField()
    title = models.CharField(max_length=255)
    message = models.TextField()
    threat_type = models.CharField(max_length=128)
    acknowledged = models.BooleanField(default=False, db_index=True)
    acknowledged_at = models.DateTimeField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.severity}: {self.title}"
