from django.contrib import admin

from .models import ClickedLinkRecord, SecurityAlert, ThreatSignature


@admin.register(ThreatSignature)
class ThreatSignatureAdmin(admin.ModelAdmin):
    list_display = ("indicator", "match_type", "threat_type", "severity", "source_feed", "is_active", "hit_count")
    list_filter = ("threat_type", "severity", "is_active")
    search_fields = ("indicator", "description")


@admin.register(ClickedLinkRecord)
class ClickedLinkRecordAdmin(admin.ModelAdmin):
    list_display = ("domain", "verdict", "risk_score", "action_taken", "client_source", "clicked_at")
    list_filter = ("verdict", "action_taken", "client_source")
    search_fields = ("url", "domain", "source_page_url")


@admin.register(SecurityAlert)
class SecurityAlertAdmin(admin.ModelAdmin):
    list_display = ("title", "severity", "verdict", "risk_score", "acknowledged", "created_at")
    list_filter = ("severity", "acknowledged")
