from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Q
from .models import AuditLog

@login_required
def audit_dashboard(request):
    if not request.session.get('is_mfa_verified', False):
        return redirect('otp_verify')

    # Strict Admin check
    if request.user.role != 'ADMIN':
        return render(request, '403.html', {'reason': 'Only Admin can view Audit Logs'}, status=403)
        
    query = request.GET.get('q', '')
    if query:
        logs_list = AuditLog.objects.filter(
            Q(actor__username__icontains=query) |
            Q(action__icontains=query) |
            Q(resource__icontains=query) |
            Q(details__icontains=query)
        )
    else:
        logs_list = AuditLog.objects.all()

    # Pagination
    paginator = Paginator(logs_list, 50) # Show 50 logs per page
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)
    
    return render(request, 'audit/audit_dashboard.html', {'page_obj': page_obj, 'query': query})
