from django.contrib import admin
from .models import AuditLog


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ('timestamp', 'actor', 'segment', 'action', 'resource', 'outcome', 'risk_score', 'risk_level')
    list_filter = ('outcome', 'risk_level', 'segment')
    search_fields = ('actor__username', 'action', 'resource', 'details')
