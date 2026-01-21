from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.db.models import Q
from .models import Patient
from .forms import PatientForm

@login_required
def patient_list(request):
    query = request.GET.get('q', '')
    if query:
        patients = Patient.objects.filter(
            Q(name__icontains=query) |
            Q(phone_number__icontains=query) |
            Q(department__icontains=query) |
            Q(diagnosis__icontains=query)
        ).order_by('-id')
    else:
        patients = Patient.objects.all().order_by('-id')
    
    return render(request, 'patients/patient_list.html', {'patients': patients, 'query': query})

@login_required
def patient_create(request):
    # ABAC Middleware handles authorization for POST (Edit), but we should double check for GET too? 
    # Actually Middleware only checks path starts with /patients/.
    # If I am Admin, I pass.
    
    if request.method == 'POST':
        form = PatientForm(request.POST)
        if form.is_valid():
            form.save()
            return redirect('patient_list')
    else:
        form = PatientForm()
    
    return render(request, 'patients/patient_form.html', {'form': form, 'title': 'Add Patient'})

@login_required
def patient_update(request, pk):
    patient = get_object_or_404(Patient, pk=pk)
    
    if request.method == 'POST':
        form = PatientForm(request.POST, instance=patient)
        if form.is_valid():
            form.save()
            return redirect('patient_list')
    else:
        form = PatientForm(instance=patient)
        
    return render(request, 'patients/patient_form.html', {'form': form, 'title': 'Edit Patient'})

@login_required
def patient_delete(request, pk):
    patient = get_object_or_404(Patient, pk=pk)
    
    if request.method == 'POST':
        patient.delete()
        return redirect('patient_list')
        
    return render(request, 'patients/patient_confirm_delete.html', {'patient': patient})
