import csv
from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from access_control.policies import PolicyEngine
from audit.models import AuditLog
from audit.signals import get_client_ip
from .forms import PatientForm
from .models import Patient


def _scoped_patients(user):
    qs = Patient.objects.all().order_by('-id')
    if user.role in ('DOCTOR', 'NURSE') and user.department:
        qs = qs.filter(department=user.department)
    return qs


@login_required
def patient_list(request):
    query = request.GET.get('q', '')
    patients = _scoped_patients(request.user)
    if query:
        patients = patients.filter(
            Q(name__icontains=query)
            | Q(phone_number__icontains=query)
            | Q(department__icontains=query)
            | Q(diagnosis__icontains=query)
        )
    return render(request, 'patients/patient_list.html', {'patients': patients, 'query': query})


@login_required
def patient_detail(request, pk):
    """Object-level ABAC check enforcing department isolation for clinical staff."""
    patient = get_object_or_404(Patient, pk=pk)
    allowed, reason = PolicyEngine.check_access(request.user, 'VIEW', 'PATIENT', resource_obj=patient)
    if not allowed:
        AuditLog.objects.create(
            actor=request.user,
            ip_address=get_client_ip(request),
            action='VIEW',
            resource=f'Patient:{patient.id} ({patient.department})',
            segment='EHR_SEGMENT',
            outcome='DENIED',
            details=reason,
        )
        return render(request, '403.html', {'reason': reason}, status=403)
    return render(request, 'patients/patient_detail.html', {'patient': patient})


@login_required
def patient_export(request):
    """Export department-scoped patient records (risk-scored as EXPORT action)."""
    allowed, reason = PolicyEngine.check_access(request.user, 'EXPORT', 'PATIENT')
    if not allowed:
        return render(request, '403.html', {'reason': reason}, status=403)

    response = HttpResponse(content_type='text/csv')
    response['Content-Disposition'] = 'attachment; filename="patients_export.csv"'
    writer = csv.writer(response)
    writer.writerow(['ID', 'Name', 'Age', 'Gender', 'Phone', 'Department', 'Diagnosis'])
    for p in _scoped_patients(request.user):
        writer.writerow([p.id, p.name, p.age, p.gender, p.phone_number, p.department, p.diagnosis])
    return response


@login_required
def patient_create(request):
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
