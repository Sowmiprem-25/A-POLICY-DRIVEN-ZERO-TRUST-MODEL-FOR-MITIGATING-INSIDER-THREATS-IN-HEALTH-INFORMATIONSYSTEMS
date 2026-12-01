from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.db.models import Q
from access_control.policies import PolicyEngine
from .models import LabTest
from .forms import LabTestForm

@login_required
def lab_dashboard(request):
    allowed, reason = PolicyEngine.check_access(request.user, 'VIEW', 'LAB')
    if not allowed:
        return render(request, '403.html', {'reason': reason}, status=403)

    query = request.GET.get('q', '')
    tests = LabTest.objects.all().select_related('patient').order_by('-created_at')
    if request.user.role in ('DOCTOR', 'NURSE') and request.user.department:
        tests = tests.filter(patient__department=request.user.department)
    if query:
        tests = tests.filter(
            Q(test_name__icontains=query) |
            Q(patient__name__icontains=query)
        )
    
    return render(request, 'lab/lab_dashboard.html', {'tests': tests, 'query': query})

@login_required
def lab_create(request):
    allowed, reason = PolicyEngine.check_access(request.user, 'EDIT', 'LAB')
    if not allowed:
        return render(request, '403.html', {'reason': reason}, status=403)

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
    allowed, reason = PolicyEngine.check_access(request.user, 'EDIT', 'LAB', resource_obj=test)
    if not allowed:
        return render(request, '403.html', {'reason': reason}, status=403)
    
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
    allowed, reason = PolicyEngine.check_access(request.user, 'EDIT', 'LAB', resource_obj=test)
    if not allowed:
        return render(request, '403.html', {'reason': reason}, status=403)
    
    if request.method == 'POST':
        test.delete()
        return redirect('lab_dashboard')
        
    return render(request, 'lab/lab_confirm_delete.html', {'test': test})
