from django.db.models import Avg, Q
from django.utils import timezone
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from drf_spectacular.utils import extend_schema
from rest_framework.authtoken.models import Token

from .models import AppSetting, ClickedLinkRecord, SecurityAlert, ThreatSignature
from .serializers import (
    AppSettingsSerializer,
    AppSettingsUpdateResponseSerializer,
    ClickedLinkRecordSerializer,
    DashboardStatsSerializer,
    ScanURLRequestSerializer,
    ScanURLResponseSerializer,
    SecurityAlertSerializer,
    ThreatSignatureSerializer,
)
from .threat_engine import scan_and_record_url


def get_boolean_setting(key, default=True):
    setting, _ = AppSetting.objects.get_or_create(
        key=key,
        defaults={"value": str(default).lower()},
    )
    return setting.value == "true"


class ScanURLAPIView(APIView):
    """URL scanning endpoint used by the dashboard and browser extension."""
    permission_classes = [AllowAny]

    @extend_schema(request=ScanURLRequestSerializer, responses=ScanURLResponseSerializer)
    def post(self, request):
        serializer = ScanURLRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        protection_enabled = get_boolean_setting("protection_enabled")
        auto_block = get_boolean_setting("auto_block_malicious")
        try:
            result = scan_and_record_url(
                raw_url=data["url"],
                source_page_url=data.get("source_page_url", ""),
                anchor_text=data.get("anchor_text", ""),
                client_source=data.get("client_source", "browser_extension"),
                protection_enabled=protection_enabled,
                auto_block=auto_block,
            )
        except ValueError as exc:
            return Response({"url": [str(exc)]}, status=status.HTTP_400_BAD_REQUEST)

        return Response(
            {
                "record": ClickedLinkRecordSerializer(result["record"]).data,
                "alert": (
                    SecurityAlertSerializer(result["alert"]).data
                    if result["alert"]
                    else None
                ),
                "should_block": result["should_block"],
                "should_notify": result["should_notify"],
            },
            status=status.HTTP_201_CREATED,
        )


class LogoutAPIView(APIView):
    def post(self, request):
        Token.objects.filter(user=request.user).delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class ClickedLinkViewSet(viewsets.ModelViewSet):
    queryset = ClickedLinkRecord.objects.all()
    serializer_class = ClickedLinkRecordSerializer
    http_method_names = ["get", "post", "delete", "head", "options"]

    def get_queryset(self):
        qs = super().get_queryset()
        verdict = self.request.query_params.get("verdict")
        search = self.request.query_params.get("q")
        if verdict and verdict != "ALL":
            qs = qs.filter(verdict=verdict)
        if search:
            qs = qs.filter(
                Q(url__icontains=search)
                | Q(domain__icontains=search)
                | Q(source_page_url__icontains=search)
            )
        return qs

    @action(detail=True, methods=["post"])
    def override(self, request, pk=None):
        record = self.get_object()
        record.action_taken = "OVERRIDDEN"
        record.save(update_fields=["action_taken"])
        return Response(self.get_serializer(record).data)


class ThreatSignatureViewSet(viewsets.ModelViewSet):
    queryset = ThreatSignature.objects.all()
    serializer_class = ThreatSignatureSerializer

    def get_queryset(self):
        qs = super().get_queryset()
        threat_type = self.request.query_params.get("threat_type")
        search = self.request.query_params.get("q")
        if threat_type and threat_type != "ALL":
            qs = qs.filter(threat_type=threat_type)
        if search:
            qs = qs.filter(
                Q(indicator__icontains=search)
                | Q(description__icontains=search)
                | Q(source_feed__icontains=search)
            )
        return qs


class SecurityAlertViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = SecurityAlert.objects.all()
    serializer_class = SecurityAlertSerializer

    def get_queryset(self):
        qs = super().get_queryset()
        if self.request.query_params.get("unacknowledged") == "true":
            qs = qs.filter(acknowledged=False)
        return qs

    @action(detail=True, methods=["post"])
    def acknowledge(self, request, pk=None):
        alert = self.get_object()
        alert.acknowledged = True
        alert.acknowledged_at = timezone.now()
        alert.save(update_fields=["acknowledged", "acknowledged_at"])
        return Response(self.get_serializer(alert).data)

    @action(detail=False, methods=["post"], url_path="acknowledge-all")
    def acknowledge_all(self, request):
        SecurityAlert.objects.filter(acknowledged=False).update(
            acknowledged=True,
            acknowledged_at=timezone.now(),
        )
        return Response({"ok": True})


class DashboardStatsAPIView(APIView):
    @extend_schema(responses=DashboardStatsSerializer)
    def get(self, request):
        total = ClickedLinkRecord.objects.count()
        malicious = ClickedLinkRecord.objects.filter(verdict="MALICIOUS").count()
        suspicious = ClickedLinkRecord.objects.filter(verdict="SUSPICIOUS").count()
        safe = ClickedLinkRecord.objects.filter(verdict="SAFE").count()
        avg_ms = ClickedLinkRecord.objects.aggregate(avg=Avg("scan_duration_ms"))["avg"] or 0.0

        protection_enabled = get_boolean_setting("protection_enabled")
        auto_block_malicious = get_boolean_setting("auto_block_malicious")

        return Response(
            {
                "total_links_scanned": total,
                "malicious_blocked": malicious,
                "suspicious_warned": suspicious,
                "safe_allowed": safe,
                "active_threat_signatures": ThreatSignature.objects.filter(is_active=True).count(),
                "unacknowledged_alerts": SecurityAlert.objects.filter(acknowledged=False).count(),
                "avg_scan_duration_ms": round(avg_ms, 2),
                "protection_enabled": protection_enabled,
                "auto_block_malicious": auto_block_malicious,
            }
        )


class AppSettingsAPIView(APIView):
    @extend_schema(responses=AppSettingsSerializer)
    def get(self, request):
        return Response({
            "protection_enabled": get_boolean_setting("protection_enabled"),
            "auto_block_malicious": get_boolean_setting("auto_block_malicious"),
        })

    @extend_schema(
        request=AppSettingsSerializer,
        responses=AppSettingsUpdateResponseSerializer,
    )
    def patch(self, request):
        serializer = AppSettingsSerializer(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        if not serializer.validated_data:
            return Response(
                {"detail": "Provide at least one setting to update."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        for key, value in serializer.validated_data.items():
            AppSetting.objects.update_or_create(
                key=key,
                defaults={"value": str(value).lower()},
            )
        return Response({"ok": True})
