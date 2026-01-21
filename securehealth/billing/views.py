from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.db.models import Q, Sum
from .models import Invoice
from .forms import InvoiceForm

@login_required
def invoice_list(request):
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
    invoice = get_object_or_404(Invoice, pk=pk)
    
    if request.method == 'POST':
        invoice.delete()
        return redirect('invoice_list')
        
    return render(request, 'billing/invoice_confirm_delete.html', {'invoice': invoice})
