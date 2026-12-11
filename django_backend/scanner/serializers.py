import hashlib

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

    def create(self, validated_data):
        indicator = validated_data["indicator"].strip().lower()
        validated_data["indicator"] = indicator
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
