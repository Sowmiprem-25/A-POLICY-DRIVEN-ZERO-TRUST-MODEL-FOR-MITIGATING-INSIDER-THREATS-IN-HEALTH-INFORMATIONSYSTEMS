from datetime import timedelta
from django.utils import timezone
from .models import AuditLog
from .signals import get_client_ip


class UEBAEngine:
    """
    User and Entity Behavior Analytics (UEBA) Engine.
    Monitors both authentication events and ongoing session behavior.
    """

    OFFICE_START = 8
    OFFICE_END = 20

    @staticmethod
    def analyze_login(user, request):
        """Analyze a login event for time anomalies and brute-force patterns."""
        alerts = []
        now = timezone.localtime(timezone.now())

        if not (UEBAEngine.OFFICE_START <= now.hour <= UEBAEngine.OFFICE_END):
            alerts.append(
                f"Time Anomaly: Login at {now.strftime('%H:%M')} is outside standard business hours (08:00-20:00)."
            )

        time_threshold = timezone.now() - timedelta(minutes=10)
        ip = get_client_ip(request) if request else None

        failed_attempts = AuditLog.objects.filter(
            action='LOGIN_ATTEMPT',
            outcome='DENIED',
            timestamp__gte=time_threshold,
            details__icontains=user.username,
        ).count()

        if failed_attempts >= 3:
            alerts.append(
                f"Security Risk: Successful login followed {failed_attempts} failed attempts (Potential Brute Force)."
            )
            should_block = True
        else:
            should_block = False

        if alerts:
            for alert in alerts:
                AuditLog.objects.create(
                    actor=user,
                    ip_address=ip,
                    action="UEBA_ALERT",
                    resource="Identity",
                    segment="IDENTITY",
                    outcome="FLAGGED",
                    risk_score=85.0 if should_block else 45.0,
                    risk_level="HIGH" if should_block else "MEDIUM",
                    details=alert,
                )

            if should_block:
                AuditLog.objects.create(
                    actor=user,
                    ip_address=ip,
                    action="AUTO_RESPONSE",
                    resource="Session",
                    segment="IDENTITY",
                    outcome="BLOCKED",
                    risk_score=90.0,
                    risk_level="HIGH",
                    details="Session terminated due to high-risk anomaly (Brute Force Pattern).",
                )
                return True, alerts, "BLOCK"

            return True, alerts, "LOG_ONLY"

        return False, [], "ALLOW"

    @staticmethod
    def monitor_request(user, request, segment_code, action):
        """
        Continuous session behavior monitoring:
        Detects rapid burst access, excessive exports, and mid-session IP drift.
        """
        alerts = []
        ip = get_client_ip(request) if request else None
        one_min_ago = timezone.now() - timedelta(seconds=60)
        five_min_ago = timezone.now() - timedelta(minutes=5)

        recent_requests = AuditLog.objects.filter(
            actor=user,
            timestamp__gte=one_min_ago,
        ).count()
        if recent_requests >= 25:
            alerts.append(
                f"Behavior Anomaly: High request burst ({recent_requests} requests in 60s)."
            )

        if action == 'EXPORT':
            recent_exports = AuditLog.objects.filter(
                actor=user,
                action='EXPORT',
                timestamp__gte=five_min_ago,
            ).count()
            if recent_exports >= 3:
                alerts.append(
                    f"Data Exfiltration Risk: Excessive export attempts ({recent_exports + 1} in 5m)."
                )

        session_ip = request.session.get('session_ip') if request else None
        if session_ip and ip and session_ip != ip:
            alerts.append(
                f"Context Anomaly: Session IP drifted from {session_ip} to {ip}."
            )

        for alert in alerts:
            AuditLog.objects.create(
                actor=user,
                ip_address=ip,
                action="UEBA_ALERT",
                resource=request.path if request else segment_code,
                segment=segment_code,
                outcome="FLAGGED",
                details=alert,
            )
        return alerts
