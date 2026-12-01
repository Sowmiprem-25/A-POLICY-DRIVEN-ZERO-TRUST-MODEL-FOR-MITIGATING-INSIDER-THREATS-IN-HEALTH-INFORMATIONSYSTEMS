from django.urls import path
from . import views

urlpatterns = [
    path('', views.login_view, name='login'),
    path('otp/', views.otp_verify_view, name='otp_verify'),
    path('dashboard/', views.dashboard_view, name='dashboard'),
    path('profile/', views.profile_settings_view, name='profile_settings'),
    path('theme/', views.set_theme_view, name='set_theme'),
    path('logout/', views.logout_view, name='logout'),
]
