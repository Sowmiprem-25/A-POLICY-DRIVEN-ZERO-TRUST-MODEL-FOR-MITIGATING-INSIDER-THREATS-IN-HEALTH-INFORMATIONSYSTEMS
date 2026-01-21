from django.shortcuts import redirect, render
from django.urls import reverse
from audit.models import AuditLog
from audit.signals import get_client_ip
from .policies import PolicyEngine

class ABACMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response
        self.exempt_urls = [
            reverse('login'), 
            reverse('otp_verify'), 
            reverse('logout'),
            '/admin/', # Django admin handled separately for now, or tighten it too
            '/favicon.ico',
            '/static/'
        ]

    def __call__(self, request):
        if self._is_exempt(request.path):
            return self.get_response(request)

        user = request.user
        
        # 1. Authentication Check
        if not user.is_authenticated:
            return redirect('login')

        # 2. MFA Check
        if not request.session.get('is_mfa_verified', False):
            # Log the attempt to bypass MFA
            self._log_access(request, user, "ACCESS_ATTEMPT", "MFA_CHECK", "DENIED", "MFA not verified")
            return redirect('otp_verify')

        # 3. URL-based coarse authorization (Module Level)
        # This maps URL paths to Resource Types for the Policy Engine
        path = request.path
        resource_type = None
        action = 'VIEW' # Default HTTP GET
        
        if request.method == 'POST':
            action = 'EDIT'

        if path.startswith('/billing/'):
            resource_type = 'BILLING'
        elif path.startswith('/lab/'):
            resource_type = 'LAB'
        elif path.startswith('/patients/'):
            resource_type = 'PATIENT'
            # Note: Object-level check happens in Views usually, but we can do some here if ID is in URL
            
        if resource_type:
            allowed, reason = PolicyEngine.check_access(user, action, resource_type)
            if not allowed:
                self._log_access(request, user, action, resource_type, "DENIED", reason)
                return render(request, '403.html', {'reason': reason}, status=403)
            else:
                # Log successful critical access
                self._log_access(request, user, action, resource_type, "ALLOWED", reason)

        return self.get_response(request)

    def _is_exempt(self, path):
         for url in self.exempt_urls:
             if path.startswith(url):
                 return True
         return False

    def _log_access(self, request, user, action, resource, outcome, details):
        AuditLog.objects.create(
            actor=user,
            ip_address=get_client_ip(request),
            action=action,
            resource=resource,
            outcome=outcome,
            details=details
        )
