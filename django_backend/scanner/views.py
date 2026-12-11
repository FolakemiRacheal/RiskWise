from django.db.models import Avg, Q
from django.utils import timezone
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import ClickedLinkRecord, SecurityAlert, ThreatSignature
from .serializers import (
    ClickedLinkRecordSerializer,
    ScanURLRequestSerializer,
    SecurityAlertSerializer,
    ThreatSignatureSerializer,
)
from .threat_engine import scan_and_record_url


class ScanURLAPIView(APIView):
    """Real-time URL scanning endpoint called by the browser extension on every click."""

    def post(self, request):
        serializer = ScanURLRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        result = scan_and_record_url(
            raw_url=data["url"],
            source_page_url=data.get("source_page_url", ""),
            anchor_text=data.get("anchor_text", ""),
            client_source=data.get("client_source", "browser_extension"),
        )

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

    @action(detail=True, methods=["post"])
    def acknowledge(self, request, pk=None):
        alert = self.get_object()
        alert.acknowledged = True
        alert.acknowledged_at = timezone.now()
        alert.save(update_fields=["acknowledged", "acknowledged_at"])
        return Response(self.get_serializer(alert).data)


class DashboardStatsAPIView(APIView):
    def get(self, request):
        total = ClickedLinkRecord.objects.count()
        malicious = ClickedLinkRecord.objects.filter(verdict="MALICIOUS").count()
        suspicious = ClickedLinkRecord.objects.filter(verdict="SUSPICIOUS").count()
        safe = ClickedLinkRecord.objects.filter(verdict="SAFE").count()
        avg_ms = ClickedLinkRecord.objects.aggregate(avg=Avg("scan_duration_ms"))["avg"] or 0.0

        return Response(
            {
                "total_links_scanned": total,
                "malicious_blocked": malicious,
                "suspicious_warned": suspicious,
                "safe_allowed": safe,
                "active_threat_signatures": ThreatSignature.objects.filter(is_active=True).count(),
                "unacknowledged_alerts": SecurityAlert.objects.filter(acknowledged=False).count(),
                "avg_scan_duration_ms": round(avg_ms, 2),
            }
        )
