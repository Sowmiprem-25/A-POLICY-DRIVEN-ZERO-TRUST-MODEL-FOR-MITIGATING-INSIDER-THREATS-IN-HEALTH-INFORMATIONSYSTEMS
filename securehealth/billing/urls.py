from django.urls import path
from . import views

urlpatterns = [
    path('', views.invoice_list, name='invoice_list'),
    path('add/', views.invoice_create, name='invoice_create'),
    path('edit/<int:pk>/', views.invoice_update, name='invoice_update'),
    path('delete/<int:pk>/', views.invoice_delete, name='invoice_delete'),
]
