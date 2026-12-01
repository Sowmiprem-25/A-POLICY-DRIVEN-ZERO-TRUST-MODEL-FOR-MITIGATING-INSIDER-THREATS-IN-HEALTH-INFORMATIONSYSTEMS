from django.contrib import admin
from .models import Invoice


@admin.register(Invoice)
class InvoiceAdmin(admin.ModelAdmin):
    list_display = ('id', 'patient', 'amount', 'status', 'issue_date', 'due_date')
    list_filter = ('status',)
    search_fields = ('patient__name', 'description')
