from django.urls import include, path
from rest_framework.authtoken.views import obtain_auth_token
from rest_framework.routers import DefaultRouter

from .views import (
    AppSettingsAPIView,
    ClickedLinkViewSet,
    DashboardStatsAPIView,
    LogoutAPIView,
    ScanURLAPIView,
    SecurityAlertViewSet,
    ThreatSignatureViewSet,
)

router = DefaultRouter()
router.register(r"links/history", ClickedLinkViewSet, basename="clicked-link")
router.register(r"threats", ThreatSignatureViewSet, basename="threat-signature")
router.register(r"alerts", SecurityAlertViewSet, basename="security-alert")

urlpatterns = [
    path("auth/token/", obtain_auth_token, name="api-token-auth"),
    path("auth/logout/", LogoutAPIView.as_view(), name="api-token-logout"),
    path("links/scan/", ScanURLAPIView.as_view(), name="scan-url"),
    path("stats/", DashboardStatsAPIView.as_view(), name="dashboard-stats"),
    path("settings/", AppSettingsAPIView.as_view(), name="app-settings"),
    path("", include(router.urls)),
]
