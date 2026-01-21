from django.utils import timezone
from datetime import timedelta
from .models import AuditLog
from .signals import get_client_ip

class UEBAEngine:
    """
    User Entity and Behavior Analytics Engine.
    Detects anomalies in user behavior.
    """
    
    # Define "Normal" working hours (e.g., 8 AM to 8 PM)
    OFFICE_START = 8
    OFFICE_END = 20
    
    @staticmethod
    def analyze_login(user, request):
        """
        Analyzes a successful login event for anomalies.
        Returns: (is_suspicious: bool, reasons: list)
        """
        alerts = []
        now = timezone.localtime(timezone.now())
        
        # 1. Time Anomaly Detection
        # Scenario: User logs in at 3 AM
        current_hour = now.hour
        if not (UEBAEngine.OFFICE_START <= current_hour <= UEBAEngine.OFFICE_END):
             alerts.append(f"Time Anomaly: Login at {now.strftime('%H:%M')} is outside standard business hours (08:00-20:00).")

        # 2. Pattern Anomaly: Check previous failures (Brute Force Indicator)
        # Scenario: User logs in successfully after 5 failed attempts in last 10 minutes
        # This implies someone might have guessed the password
        time_threshold = timezone.now() - timedelta(minutes=10)
        ip = get_client_ip(request)
        
        failed_attempts = AuditLog.objects.filter(
            action='LOGIN_ATTEMPT',
            outcome='DENIED',
            timestamp__gte=time_threshold,
            details__icontains=user.username
        ).count()
        
        if failed_attempts >= 3:
            alerts.append(f"Security Risk: Successful login followed {failed_attempts} failed attempts (Potential Brute Force).")
            # Risk Level: HIGH -> Recommendation: BLOCK
            should_block = True
        else:
            should_block = False

        # 3. Log any generated alerts
        if alerts:
            for alert in alerts:
                AuditLog.objects.create(
                    actor=user,
                    ip_address=ip,
                    action="UEBA_ALERT",
                    resource="Identity",
                    outcome="FLAGGED",
                    details=alert
                )
            
            # If blocking, log the enforcement action too
            if should_block:
                AuditLog.objects.create(
                    actor=user,
                    ip_address=ip,
                    action="AUTO_RESPONSE",
                    resource="Session",
                    outcome="BLOCKED",
                    details="Session terminated due to high-risk anomaly (Brute Force Pattern)."
                )
                return True, alerts, "BLOCK"
                
            return True, alerts, "LOG_ONLY"
            
        return False, [], "ALLOW"
