from django.dispatch import receiver
from django.contrib.auth.signals import user_logged_in, user_login_failed
from .models import AuditLog

def get_client_ip(request):
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        ip = x_forwarded_for.split(',')[0]
    else:
        ip = request.META.get('REMOTE_ADDR')
    return ip

@receiver(user_logged_in)
def log_user_login(sender, request, user, **kwargs):
    AuditLog.objects.create(
        actor=user,
        ip_address=get_client_ip(request),
        action="LOGIN",
        resource="WebApp",
        outcome="ALLOWED",
        details="User logged in successfully"
    )

@receiver(user_login_failed)
def log_user_login_failed(sender, credentials, request, **kwargs):
    AuditLog.objects.create(
        actor=None, # User is not authenticated yet
        ip_address=get_client_ip(request) if request else None,
        action="LOGIN_ATTEMPT",
        resource="WebApp",
        outcome="DENIED",
        details=f"Failed login attempt for username: {credentials.get('username')}"
    )
