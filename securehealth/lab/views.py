from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.db.models import Q
from .models import LabTest
from .forms import LabTestForm

@login_required
def lab_dashboard(request):
    query = request.GET.get('q', '')
    if query:
        tests = LabTest.objects.filter(
            Q(test_name__icontains=query) |
            Q(patient__name__icontains=query)
        ).select_related('patient').order_by('-created_at')
    else:
        tests = LabTest.objects.all().select_related('patient').order_by('-created_at')
    
    return render(request, 'lab/lab_dashboard.html', {'tests': tests, 'query': query})

@login_required
def lab_create(request):
    if request.method == 'POST':
        form = LabTestForm(request.POST)
        if form.is_valid():
            form.save()
            return redirect('lab_dashboard')
    else:
        form = LabTestForm()
    
    return render(request, 'lab/lab_form.html', {'form': form, 'title': 'Order Lab Test'})

@login_required
def lab_update(request, pk):
    test = get_object_or_404(LabTest, pk=pk)
    
    if request.method == 'POST':
        form = LabTestForm(request.POST, instance=test)
        if form.is_valid():
            form.save()
            return redirect('lab_dashboard')
    else:
        form = LabTestForm(instance=test)
        
    return render(request, 'lab/lab_form.html', {'form': form, 'title': 'Update Lab Result'})

@login_required
def lab_delete(request, pk):
    test = get_object_or_404(LabTest, pk=pk)
    
    if request.method == 'POST':
        test.delete()
        return redirect('lab_dashboard')
        
    return render(request, 'lab/lab_confirm_delete.html', {'test': test})
