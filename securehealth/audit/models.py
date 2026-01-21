from django.db import models
from django.conf import settings

class AuditLog(models.Model):
    OUTCOME_CHOICES = (
        ('ALLOWED', 'Allowed'),
        ('DENIED', 'Denied'),
        ('ERROR', 'Error'),
    )

    timestamp = models.DateTimeField(auto_now_add=True)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    action = models.CharField(max_length=255) # e.g., "VIEW_PATIENT", "LOGIN_ATTEMPT"
    resource = models.CharField(max_length=255) # e.g., "/patients/list/", "Patient:JohnDoe"
    outcome = models.CharField(max_length=10, choices=OUTCOME_CHOICES)
    details = models.TextField(blank=True, null=True) # JSON or text details

    class Meta:
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.timestamp} - {self.actor} - {self.action} - {self.outcome}"
