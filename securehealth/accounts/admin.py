from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from .models import User


@admin.register(User)
class UserAdmin(BaseUserAdmin):
    list_display = ('username', 'email', 'role', 'department', 'mfa_enrolled', 'is_staff')
    list_filter = ('role', 'department', 'mfa_enrolled')
    fieldsets = BaseUserAdmin.fieldsets + (
        ('Zero Trust Attributes', {'fields': ('role', 'department', 'totp_secret', 'mfa_enrolled')}),
    )
    add_fieldsets = BaseUserAdmin.add_fieldsets + (
        ('Zero Trust Attributes', {'fields': ('email', 'role', 'department')}),
    )
