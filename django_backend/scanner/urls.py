from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import (
    ClickedLinkViewSet,
    DashboardStatsAPIView,
    ScanURLAPIView,
    SecurityAlertViewSet,
    ThreatSignatureViewSet,
)

router = DefaultRouter()
router.register(r"links/history", ClickedLinkViewSet, basename="clicked-link")
router.register(r"threats", ThreatSignatureViewSet, basename="threat-signature")
router.register(r"alerts", SecurityAlertViewSet, basename="security-alert")

urlpatterns = [
    path("links/scan/", ScanURLAPIView.as_view(), name="scan-url"),
    path("stats/", DashboardStatsAPIView.as_view(), name="dashboard-stats"),
    path("", include(router.urls)),
]
