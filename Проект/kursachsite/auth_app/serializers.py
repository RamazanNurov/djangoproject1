from rest_framework import serializers
from django.contrib.auth import authenticate
from .models import CustomUser, FIDO2Key, AuthenticationLog, BackupCode


class UserRegistrationSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, min_length=8)
    password_confirm = serializers.CharField(write_only=True)

    class Meta:
        model = CustomUser
        fields = ('username', 'email', 'password', 'password_confirm', 'first_name', 'last_name')

    def validate(self, attrs):
        if attrs['password'] != attrs['password_confirm']:
            raise serializers.ValidationError({"password_confirm": "Пароли не совпадают"})
        return attrs

    def create(self, validated_data):
        validated_data.pop('password_confirm')
        user = CustomUser.objects.create_user(
            username=validated_data['username'],
            email=validated_data['email'],
            password=validated_data['password'],
            first_name=validated_data.get('first_name', ''),
            last_name=validated_data.get('last_name', '')
        )
        return user


class UserLoginSerializer(serializers.Serializer):
    username = serializers.CharField()
    password = serializers.CharField(write_only=True)

    def validate(self, attrs):
        username = attrs.get('username')
        password = attrs.get('password')

        if username and password:
            user = authenticate(username=username, password=password)
            if not user:
                raise serializers.ValidationError("Неверные учетные данные")
            if not user.is_active:
                raise serializers.ValidationError("Аккаунт деактивирован")
            attrs['user'] = user
        else:
            raise serializers.ValidationError("Необходимо указать логин и пароль")

        return attrs


class FIDO2KeySerializer(serializers.ModelSerializer):
    class Meta:
        model = FIDO2Key
        fields = ('id', 'name', 'authenticator_type', 'created_at', 'last_used', 'is_active')
        read_only_fields = ('id', 'authenticator_type', 'created_at', 'last_used')


class FIDO2KeyCreateSerializer(serializers.ModelSerializer):
    class Meta:
        model = FIDO2Key
        fields = ('name',)


class AuthenticationLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = AuthenticationLog
        fields = ('auth_method', 'result', 'ip_address', 'timestamp', 'details')


class UserProfileSerializer(serializers.ModelSerializer):
    fido2_keys = FIDO2KeySerializer(many=True, read_only=True)
    auth_logs = AuthenticationLogSerializer(many=True, read_only=True)

    class Meta:
        model = CustomUser
        fields = ('username', 'email', 'first_name', 'last_name', 'date_joined',
                  'fido2_enabled', 'fido2_keys', 'auth_logs')


class BackupCodeSerializer(serializers.ModelSerializer):
    class Meta:
        model = BackupCode
        fields = ('code', 'is_used', 'created_at', 'used_at')
        read_only_fields = ('code', 'is_used', 'created_at', 'used_at')