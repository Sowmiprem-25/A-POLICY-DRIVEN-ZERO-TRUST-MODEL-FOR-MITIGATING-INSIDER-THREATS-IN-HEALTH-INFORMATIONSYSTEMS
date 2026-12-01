from django.urls import path
from . import views

urlpatterns = [
    path('list/', views.patient_list, name='patient_list'),
    path('export/', views.patient_export, name='patient_export'),
    path('<int:pk>/', views.patient_detail, name='patient_detail'),
    path('add/', views.patient_create, name='patient_create'),
    path('edit/<int:pk>/', views.patient_update, name='patient_update'),
    path('delete/<int:pk>/', views.patient_delete, name='patient_delete'),
]
