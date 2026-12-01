from django.contrib import admin
from .models import MicroSegmentPolicy, RiskConfiguration, TrustedDevice


@admin.register(TrustedDevice)
class TrustedDeviceAdmin(admin.ModelAdmin):
    list_display = ('user', 'device_name', 'ip_address', 'status', 'last_seen')
    list_filter = ('status',)
    search_fields = ('user__username', 'device_name', 'ip_address')


@admin.register(MicroSegmentPolicy)
class MicroSegmentPolicyAdmin(admin.ModelAdmin):
    list_display = ('segment_code', 'name', 'url_prefix', 'sensitivity', 'allowed_roles', 'max_risk_threshold', 'is_isolated')
    list_filter = ('sensitivity', 'is_isolated')


@admin.register(RiskConfiguration)
class RiskConfigurationAdmin(admin.ModelAdmin):
    list_display = ('w_user', 'w_device', 'w_context', 'w_behavior', 'low_threshold', 'medium_threshold')
