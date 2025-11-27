from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from .models import CustomUser, FIDO2Key, AuthenticationLog, BackupCode, UserSession

@admin.register(CustomUser)
class CustomUserAdmin(UserAdmin):
    list_display = ('username', 'email', 'first_name', 'last_name', 'fido2_enabled', 'date_joined')
    list_filter = ('fido2_enabled', 'is_staff', 'is_superuser', 'date_joined')
    fieldsets = UserAdmin.fieldsets + (
        ('FIDO2 Settings', {
            'fields': ('fido2_enabled',)
        }),
    )

@admin.register(FIDO2Key)
class FIDO2KeyAdmin(admin.ModelAdmin):
    list_display = ('user', 'name', 'authenticator_type', 'created_at', 'last_used', 'is_active')
    list_filter = ('authenticator_type', 'is_active', 'created_at')
    search_fields = ('user__username', 'name')
    readonly_fields = ('created_at', 'last_used')

@admin.register(AuthenticationLog)
class AuthenticationLogAdmin(admin.ModelAdmin):
    list_display = ('user', 'auth_method', 'result', 'ip_address', 'timestamp')
    list_filter = ('auth_method', 'result', 'timestamp')
    search_fields = ('user__username', 'ip_address')
    readonly_fields = ('timestamp',)

@admin.register(BackupCode)
class BackupCodeAdmin(admin.ModelAdmin):
    list_display = ('user', 'code', 'is_used', 'created_at', 'used_at')
    list_filter = ('is_used', 'created_at')
    search_fields = ('user__username', 'code')
    readonly_fields = ('created_at', 'used_at')

@admin.register(UserSession)
class UserSessionAdmin(admin.ModelAdmin):
    list_display = ('user', 'session_key', 'created_at', 'expires_at', 'is_active')
    list_filter = ('is_active', 'created_at')
    search_fields = ('user__username', 'session_key')
    readonly_fields = ('created_at',)