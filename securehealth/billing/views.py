from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.db.models import Q, Sum
from .models import Invoice
from .forms import InvoiceForm

def _require_billing_access(request, edit=False):
    if edit:
        if request.user.role != 'BILLING':
            return render(
                request,
                '403.html',
                {'reason': "Only Billing Officer login can manage billing records"},
                status=403,
            )
        return None
    if request.user.role not in ('ADMIN', 'BILLING'):
        return render(
            request,
            '403.html',
            {'reason': f"Role {request.user.role} denied billing access"},
            status=403,
        )
    return None


@login_required
def invoice_list(request):
    denied = _require_billing_access(request, edit=False)
    if denied:
        return denied

    query = request.GET.get('q', '')
    if query:
        invoices = Invoice.objects.filter(
            Q(patient__name__icontains=query) |
            Q(description__icontains=query)
        ).select_related('patient').order_by('-issue_date')
    else:
        invoices = Invoice.objects.all().select_related('patient').order_by('-issue_date')
        
    total_due = invoices.filter(status='UNPAID').aggregate(Sum('amount'))['amount__sum'] or 0
    total_overdue = invoices.filter(status='OVERDUE').aggregate(Sum('amount'))['amount__sum'] or 0
    
    context = {
        'invoices': invoices,
        'query': query,
        'total_due': total_due,
        'total_overdue': total_overdue
    }
    return render(request, 'billing/invoice_list.html', context)

@login_required
def invoice_create(request):
    denied = _require_billing_access(request, edit=True)
    if denied:
        return denied

    if request.method == 'POST':
        form = InvoiceForm(request.POST)
        if form.is_valid():
            form.save()
            return redirect('invoice_list')
    else:
        form = InvoiceForm()
    
    return render(request, 'billing/invoice_form.html', {'form': form, 'title': 'Create Invoice'})

@login_required
def invoice_update(request, pk):
    denied = _require_billing_access(request, edit=True)
    if denied:
        return denied

    invoice = get_object_or_404(Invoice, pk=pk)
    
    if request.method == 'POST':
        form = InvoiceForm(request.POST, instance=invoice)
        if form.is_valid():
            form.save()
            return redirect('invoice_list')
    else:
        form = InvoiceForm(instance=invoice)
        
    return render(request, 'billing/invoice_form.html', {'form': form, 'title': 'Edit Invoice'})

@login_required
def invoice_delete(request, pk):
    denied = _require_billing_access(request, edit=True)
    if denied:
        return denied

    invoice = get_object_or_404(Invoice, pk=pk)
    
    if request.method == 'POST':
        invoice.delete()
        return redirect('invoice_list')
        
    return render(request, 'billing/invoice_confirm_delete.html', {'invoice': invoice})
