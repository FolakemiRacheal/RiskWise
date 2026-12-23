import hashlib
from urllib.parse import urlparse

from rest_framework import serializers

from .models import ClickedLinkRecord, SecurityAlert, ThreatSignature


class ThreatSignatureSerializer(serializers.ModelSerializer):
    class Meta:
        model = ThreatSignature
        fields = [
            "id",
            "indicator",
            "match_type",
            "threat_type",
            "severity",
            "source_feed",
            "description",
            "sha256_hash",
            "is_active",
            "hit_count",
            "created_at",
        ]
        read_only_fields = ["id", "sha256_hash", "hit_count", "created_at"]

    def validate(self, attrs):
        indicator = attrs.get("indicator", self.instance.indicator if self.instance else "").strip()
        match_type = attrs.get("match_type", self.instance.match_type if self.instance else "domain_suffix")
        if match_type != "url_pattern":
            indicator = indicator.lower()
        duplicates = ThreatSignature.objects.filter(indicator__iexact=indicator)
        if self.instance:
            duplicates = duplicates.exclude(pk=self.instance.pk)
        if duplicates.exists():
            raise serializers.ValidationError({"indicator": "A threat signature with this indicator already exists."})
        attrs["indicator"] = indicator
        return attrs

    def create(self, validated_data):
        indicator = validated_data["indicator"]
        validated_data["sha256_hash"] = hashlib.sha256(indicator.encode("utf-8")).hexdigest()
        return super().create(validated_data)


class ClickedLinkRecordSerializer(serializers.ModelSerializer):
    class Meta:
        model = ClickedLinkRecord
        fields = [
            "id",
            "url",
            "normalized_url",
            "domain",
            "sha256_url",
            "source_page_url",
            "anchor_text",
            "client_source",
            "verdict",
            "risk_score",
            "action_taken",
            "matched_threats",
            "heuristic_flags",
            "scan_duration_ms",
            "clicked_at",
        ]


class SecurityAlertSerializer(serializers.ModelSerializer):
    class Meta:
        model = SecurityAlert
        fields = [
            "id",
            "clicked_link_id",
            "url",
            "domain",
            "severity",
            "verdict",
            "risk_score",
            "title",
            "message",
            "threat_type",
            "acknowledged",
            "acknowledged_at",
            "created_at",
        ]


class ScanURLRequestSerializer(serializers.Serializer):
    url = serializers.CharField(max_length=2048, required=True)
    source_page_url = serializers.CharField(max_length=2048, required=False, allow_blank=True, default="")
    anchor_text = serializers.CharField(max_length=512, required=False, allow_blank=True, default="")
    client_source = serializers.CharField(max_length=64, required=False, default="browser_extension")

    def validate_url(self, value):
        candidate = value.strip()
        if not candidate:
            raise serializers.ValidationError("This field may not be blank.")
        if not candidate.startswith(("javascript:", "data:")) and "://" not in candidate:
            candidate = "https://" + candidate
        try:
            parsed = urlparse(candidate)
            hostname = parsed.hostname
        except ValueError as exc:
            raise serializers.ValidationError("Enter a valid URL.") from exc
        if parsed.scheme.lower() in ("http", "https") and not hostname:
            raise serializers.ValidationError("Enter a valid URL.")
        return value


class ScanURLResponseSerializer(serializers.Serializer):
    record = ClickedLinkRecordSerializer()
    alert = SecurityAlertSerializer(allow_null=True)
    should_block = serializers.BooleanField()
    should_notify = serializers.BooleanField()


class DashboardStatsSerializer(serializers.Serializer):
    total_links_scanned = serializers.IntegerField()
    malicious_blocked = serializers.IntegerField()
    suspicious_warned = serializers.IntegerField()
    safe_allowed = serializers.IntegerField()
    active_threat_signatures = serializers.IntegerField()
    unacknowledged_alerts = serializers.IntegerField()
    avg_scan_duration_ms = serializers.FloatField()
    protection_enabled = serializers.BooleanField()
    auto_block_malicious = serializers.BooleanField()


class AppSettingsSerializer(serializers.Serializer):
    protection_enabled = serializers.BooleanField(required=False)
    auto_block_malicious = serializers.BooleanField(required=False)


class AppSettingsUpdateResponseSerializer(serializers.Serializer):
    ok = serializers.BooleanField()
