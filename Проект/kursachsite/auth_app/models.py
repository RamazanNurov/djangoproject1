from django.db import models
from django.contrib.auth.models import AbstractUser
import secrets


class CustomUser(AbstractUser):
    email = models.EmailField(unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    # Дополнительные поля для FIDO2
    fido2_enabled = models.BooleanField(default=False)

    class Meta:
        db_table = 'auth_user'

    def __str__(self):
        return self.username


class FIDO2Key(models.Model):
    AUTHENTICATOR_TYPES = [
        ('usb', 'USB Key'),
        ('nfc', 'NFC Key'),
        ('ble', 'Bluetooth Key'),
        ('internal', 'Internal Authenticator'),
        ('hybrid', 'Hybrid'),
    ]

    user = models.ForeignKey(CustomUser, on_delete=models.CASCADE, related_name='fido2_keys')
    name = models.CharField(max_length=100, default='My Security Key')
    credential_id = models.TextField(unique=True)  # Base64 encoded credential ID
    public_key = models.TextField()  # Base64 encoded public key
    sign_count = models.IntegerField(default=0)
    authenticator_type = models.CharField(max_length=20, choices=AUTHENTICATOR_TYPES, default='usb')

    # Дополнительная информация
    aaguid = models.CharField(max_length=36, blank=True, null=True)  # Authenticator GUID
    created_at = models.DateTimeField(auto_now_add=True)
    last_used = models.DateTimeField(null=True, blank=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        db_table = 'fido2_keys'
        verbose_name = 'FIDO2 Key'
        verbose_name_plural = 'FIDO2 Keys'

    def __str__(self):
        return f"{self.user.username} - {self.name}"


class AuthenticationLog(models.Model):
    AUTH_METHODS = [
        ('password', 'Password'),
        ('fido2', 'FIDO2'),
        ('backup', 'Backup Code'),
    ]

    AUTH_RESULTS = [
        ('success', 'Success'),
        ('failure', 'Failure'),
        ('error', 'Error'),
    ]

    user = models.ForeignKey(CustomUser, on_delete=models.CASCADE, related_name='auth_logs')
    auth_method = models.CharField(max_length=20, choices=AUTH_METHODS)
    result = models.CharField(max_length=20, choices=AUTH_RESULTS)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    details = models.TextField(blank=True)

    class Meta:
        db_table = 'auth_logs'
        verbose_name = 'Authentication Log'
        verbose_name_plural = 'Authentication Logs'
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.user.username} - {self.auth_method} - {self.result} - {self.timestamp}"


class BackupCode(models.Model):
    user = models.ForeignKey(CustomUser, on_delete=models.CASCADE, related_name='backup_codes')
    code = models.CharField(max_length=10, unique=True)
    is_used = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = 'backup_codes'
        verbose_name = 'Backup Code'
        verbose_name_plural = 'Backup Codes'

    def __str__(self):
        return f"{self.user.username} - {self.code}"


class UserSession(models.Model):
    user = models.ForeignKey(CustomUser, on_delete=models.CASCADE, related_name='sessions')
    session_key = models.CharField(max_length=40, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    ip_address = models.GenericIPAddressField()
    user_agent = models.TextField()
    is_active = models.BooleanField(default=True)

    class Meta:
        db_table = 'user_sessions'
        verbose_name = 'User Session'
        verbose_name_plural = 'User Sessions'
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.user.username} - {self.created_at}"