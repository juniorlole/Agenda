"""agenda URL Configuration

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/4.1/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
from django.contrib import admin
import django.contrib.auth.views as auth_views
from django.urls import path
from . import views

urlpatterns = [

    path('', views.home, name='home'),
    path('signup/', views.signup, name='signup'),
    path('signin/', views.signin, name='signin'),
    path('logout/', views.logout_view, name='logout'),
    path('signup/signin/', views.signin, name='signin'),
    path('calendar/', views.calendar, name='calendar'),
    path('calendar/<uuid:event_id>/', views.event_detail, name='event_detail'),
    path('calendar/<uuid:event_id>/modify_event/', views.modify_event, name='modify_event'),
    path('calendar/event/', views.create_event, name='event'),
    path('calendar/contact/', views.add_contact, name='contact'),
    path('calendar/notifications/', views.notifications, name='notifications'),
    path('calendar/notifications/<uuid:event_id>/', views.event_detail_guest, name='event_detail_guest'),
    path('signin/password_reset/', views.reset_password, name='reset_password'),
    path('reset-password/<str:token>/', views.reset_password_confirm, name='reset-password-confirm')
]
