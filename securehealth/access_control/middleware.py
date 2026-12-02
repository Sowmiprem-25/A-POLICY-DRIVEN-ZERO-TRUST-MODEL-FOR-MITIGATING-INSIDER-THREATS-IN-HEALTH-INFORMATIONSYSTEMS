import time
from django.contrib import messages
from django.contrib.auth import logout
from django.shortcuts import redirect, render
from django.urls import reverse
from audit.models import AuditLog
from audit.signals import get_client_ip
from audit.ueba import UEBAEngine
from .policies import PolicyEngine
from .risk_engine import RiskScoringEngine, get_or_register_device


class ABACMiddleware:
    """
    Zero Trust Policy Enforcement Point (PEP):
    Enforces continuous identity + MFA + ABAC + Micro-Segmentation + Adaptive Risk Scoring.
    """

    SEGMENT_ROUTES = (
        ('/billing/', 'BILLING', 'BILLING_SEGMENT'),
        ('/lab/', 'LAB', 'LAB_SEGMENT'),
        ('/patients/', 'PATIENT', 'EHR_SEGMENT'),
        ('/imaging/', 'IMAGING', 'IMAGING_SEGMENT'),
        ('/audit/', 'AUDIT', 'AUDIT_SEGMENT'),
        ('/security/', 'AUDIT', 'AUDIT_SEGMENT'),
    )

    def __init__(self, get_response):
        self.get_response = get_response
        self.exact_exempt_urls = {
            reverse('login'),
            reverse('otp_verify'),
            reverse('logout'),
            '/favicon.ico',
        }
        self.prefix_exempt_urls = (
            '/admin/',
            '/static/',
        )

    def __call__(self, request):
        if self._is_exempt(request.path):
            return self.get_response(request)

        user = request.user

        # 1. Authentication Check
        if not user.is_authenticated:
            return redirect('login')

        # 2. MFA Check
        if not request.session.get('is_mfa_verified', False):
            self._log_access(
                request, user, "ACCESS_ATTEMPT", "MFA_CHECK", "IDENTITY", "DENIED",
                "MFA not verified",
            )
            return redirect('otp_verify')

        # 2b. Idle Session Timeout Check (5 minutes = 300 seconds)
        last_activity = request.session.get('last_activity_at')
        now_ts = time.time()
        if last_activity is not None and (now_ts - float(last_activity)) > 300:
            self._log_access(
                request,
                user,
                "IDLE_TIMEOUT",
                "Session",
                "IDENTITY",
                "FLAGGED",
                "Session auto-terminated after 5 minutes of inactivity.",
                risk={'risk_score': 40.0, 'risk_level': 'MEDIUM'},
            )
            logout(request)
            messages.warning(
                request,
                "Security Alert: Your session was logged out after 5 minutes of inactivity.",
            )
            return redirect('login')

        # Skip heavy telemetry logging for background theme preference sync
        if request.path == '/theme/':
            return self.get_response(request)

        request.session['last_activity_at'] = now_ts

        start = time.perf_counter()
        device = get_or_register_device(user, request, auto_trust=False)

        path = request.path
        action = 'VIEW'
        if '/export/' in path:
            action = 'EXPORT'
        elif request.method == 'POST' or any(seg in path for seg in ('/add/', '/edit/', '/delete/', '/device/')):
            action = 'EDIT'

        resource_type = None
        segment_code = ''
        for prefix, rtype, seg in self.SEGMENT_ROUTES:
            if path.startswith(prefix):
                resource_type = rtype
                segment_code = seg
                break

        if resource_type:
            # 3. Continuous Behavior Monitoring (UEBA)
            UEBAEngine.monitor_request(user, request, segment_code, action)

            # 4. ABAC + Micro-Segmentation Check
            allowed, abac_reason = PolicyEngine.check_access(user, action, resource_type)

            # 5. Adaptive Risk Assessment (Eq. 1: R = w1U + w2D + w3C + w4B)
            risk = RiskScoringEngine.evaluate(
                user=user,
                action=action,
                resource_type=resource_type,
                segment_code=segment_code,
                device=device,
                request=request,
            )
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)

            if not allowed:
                self._log_access(
                    request, user, action, resource_type, segment_code, "DENIED",
                    abac_reason, risk=risk, device=device, response_time_ms=elapsed_ms,
                )
                return render(request, '403.html', {'reason': abac_reason, 'risk': risk}, status=403)

            if risk['decision'] == 'BLOCK':
                reason = (
                    f"High Risk Score ({risk['risk_score']}/100 - {risk['risk_level']}): "
                    f"{risk['reason']}"
                )
                self._log_access(
                    request, user, action, resource_type, segment_code, "BLOCKED",
                    reason, risk=risk, device=device, response_time_ms=elapsed_ms,
                )
                return render(request, '403.html', {'reason': reason, 'risk': risk}, status=403)

            if risk['decision'] == 'CHALLENGE':
                step_up_valid = request.session.get('step_up_verified_until', 0) > time.time()
                if not step_up_valid:
                    reason = (
                        f"Medium Risk Score ({risk['risk_score']}/100): "
                        f"Step-Up MFA required ({risk['reason']})"
                    )
                    self._log_access(
                        request, user, action, resource_type, segment_code, "CHALLENGE",
                        reason, risk=risk, device=device, response_time_ms=elapsed_ms,
                    )
                    request.session['step_up_required'] = True
                    request.session['step_up_next'] = request.get_full_path()
                    request.session['step_up_reason'] = reason
                    return redirect('otp_verify')

            self._log_access(
                request, user, action, resource_type, segment_code, "ALLOWED",
                f"{abac_reason} | Risk={risk['risk_score']} ({risk['risk_level']})",
                risk=risk, device=device, response_time_ms=elapsed_ms,
            )

        return self.get_response(request)

    def _is_exempt(self, path):
        if path in self.exact_exempt_urls:
            return True
        return any(path.startswith(url) for url in self.prefix_exempt_urls)

    def _log_access(
        self,
        request,
        user,
        action,
        resource,
        segment,
        outcome,
        details,
        risk=None,
        device=None,
        response_time_ms=None,
    ):
        risk = risk or {}
        AuditLog.objects.create(
            actor=user,
            ip_address=get_client_ip(request),
            location=risk.get('location', ''),
            action=action,
            resource=resource,
            segment=segment,
            outcome=outcome,
            risk_score=risk.get('risk_score'),
            risk_level=risk.get('risk_level', ''),
            user_risk=risk.get('u_score'),
            device_risk=risk.get('d_score'),
            context_risk=risk.get('c_score'),
            behavior_risk=risk.get('b_score'),
            device_info=f"{device.device_name} ({device.status})" if device else '',
            response_time_ms=response_time_ms,
            details=details,
        )
