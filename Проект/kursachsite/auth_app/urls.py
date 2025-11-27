from django.urls import path
from . import views

urlpatterns = [
    # Аутентификация
    path('register/', views.register_user, name='register'),
    path('login/', views.login_user, name='login'),
    path('logout/', views.logout_user, name='logout'),
    path('profile/', views.user_profile, name='profile'),

    # FIDO2 регистрация
    path('fido2/registration/start/', views.fido2_registration_start, name='fido2_registration_start'),
    path('fido2/registration/finish/', views.fido2_registration_finish, name='fido2_registration_finish'),

    # FIDO2 аутентификация
    path('fido2/check-support/<str:username>/', views.check_fido2_support, name='check_fido2_support'),
    path('fido2/authentication/start/<str:username>/', views.fido2_authentication_start,
         name='fido2_authentication_start'),
    path('fido2/authentication/finish/', views.fido2_authentication_finish, name='fido2_authentication_finish'),

    # Управление ключами
    path('fido2/keys/', views.list_fido2_keys, name='list_fido2_keys'),
    path('fido2/keys/<int:key_id>/', views.delete_fido2_key, name='delete_fido2_key'),
]