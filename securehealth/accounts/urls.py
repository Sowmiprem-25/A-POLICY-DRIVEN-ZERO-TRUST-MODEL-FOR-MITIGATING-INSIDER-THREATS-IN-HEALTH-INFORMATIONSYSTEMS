from django.urls import path
from . import views

urlpatterns = [
    path('', views.login_view, name='login'),
    path('otp/', views.otp_verify_view, name='otp_verify'),
    path('dashboard/', views.dashboard_view, name='dashboard'),
    path('logout/', views.logout_view, name='logout'),
]
