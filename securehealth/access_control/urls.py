from django.urls import path
from . import views

urlpatterns = [
    path('', views.security_center, name='security_center'),
    path('dataset.csv', views.download_dataset_csv, name='download_dataset_csv'),
]
