from django.urls import path
from . import views

urlpatterns = [
    path('', views.imaging_list, name='imaging_list'),
    path('add/', views.imaging_create, name='imaging_create'),
    path('edit/<int:pk>/', views.imaging_update, name='imaging_update'),
    path('delete/<int:pk>/', views.imaging_delete, name='imaging_delete'),
]
