import json
import base64
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django.contrib.auth import login, logout, authenticate
from django.contrib.auth.decorators import login_required
from django.utils.decorators import method_decorator
from django.views import View
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from .models import CustomUser, FIDO2Key, AuthenticationLog, BackupCode, UserSession
from .serializers import (
    UserRegistrationSerializer, UserLoginSerializer, FIDO2KeySerializer,
    FIDO2KeyCreateSerializer, UserProfileSerializer, BackupCodeSerializer
)
from .utils.webauthn_utils import WebAuthnHelper


class AuthView(View):
    @method_decorator(csrf_exempt)
    def dispatch(self, *args, **kwargs):
        return super().dispatch(*args, **kwargs)


@api_view(['POST'])
@permission_classes([AllowAny])
def register_user(request):
    """Регистрация нового пользователя"""
    serializer = UserRegistrationSerializer(data=request.data)

    if serializer.is_valid():
        user = serializer.save()

        # Логируем успешную регистрацию
        AuthenticationLog.objects.create(
            user=user,
            auth_method='password',
            result='success',
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', ''),
            details='User registration'
        )

        return Response({
            'success': True,
            'message': 'Пользователь успешно зарегистрирован',
            'user_id': user.id
        }, status=status.HTTP_201_CREATED)

    return Response({
        'success': False,
        'errors': serializer.errors
    }, status=status.HTTP_400_BAD_REQUEST)


@api_view(['POST'])
@permission_classes([AllowAny])
def login_user(request):
    """Аутентификация пользователя по логину/паролю"""
    serializer = UserLoginSerializer(data=request.data)

    if serializer.is_valid():
        user = serializer.validated_data['user']
        login(request, user)

        # Логируем успешный вход
        AuthenticationLog.objects.create(
            user=user,
            auth_method='password',
            result='success',
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', ''),
            details='Password authentication'
        )

        return Response({
            'success': True,
            'message': 'Вход выполнен успешно',
            'user': {
                'id': user.id,
                'username': user.username,
                'email': user.email
            }
        })

    # Логируем неудачную попытку входа
    username = request.data.get('username')
    try:
        user = CustomUser.objects.get(username=username)
        AuthenticationLog.objects.create(
            user=user,
            auth_method='password',
            result='failure',
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', ''),
            details='Invalid password'
        )
    except CustomUser.DoesNotExist:
        pass

    return Response({
        'success': False,
        'errors': serializer.errors
    }, status=status.HTTP_400_BAD_REQUEST)


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def logout_user(request):
    """Выход пользователя из системы"""
    logout(request)
    return Response({
        'success': True,
        'message': 'Выход выполнен успешно'
    })


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def user_profile(request):
    """Получение профиля пользователя"""
    serializer = UserProfileSerializer(request.user)
    return Response(serializer.data)


@api_view(['GET'])
@permission_classes([AllowAny])
def check_fido2_support(request, username):
    """Проверка наличия FIDO2 ключей у пользователя"""
    try:
        user = CustomUser.objects.get(username=username)
        has_fido2_keys = FIDO2Key.objects.filter(user=user, is_active=True).exists()

        return Response({
            'has_fido2_keys': has_fido2_keys,
            'username': username
        })

    except CustomUser.DoesNotExist:
        return Response({
            'has_fido2_keys': False,
            'username': username,
            'error': 'Пользователь не найден'
        }, status=status.HTTP_404_NOT_FOUND)


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def fido2_registration_start(request):
    """Начало процесса регистрации FIDO2 ключа"""
    try:
        options, challenge = WebAuthnHelper.generate_registration_options(
            request.user,
            request.data.get('key_name', 'My Security Key')
        )

        # Сохраняем challenge в сессии
        request.session['fido2_registration_challenge'] = WebAuthnHelper.bytes_to_base64url(challenge)
        request.session['fido2_key_name'] = request.data.get('key_name', 'My Security Key')

        return Response({
            'options': json.loads(options_to_json(options))
        })

    except Exception as e:
        return Response({
            'error': f'Ошибка при генерации опций регистрации: {str(e)}'
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def fido2_registration_finish(request):
    """Завершение процесса регистрации FIDO2 ключа"""
    try:
        # Получаем challenge из сессии
        challenge_b64 = request.session.get('fido2_registration_challenge')
        key_name = request.session.get('fido2_key_name', 'My Security Key')

        if not challenge_b64:
            return Response({
                'error': 'Challenge не найден в сессии'
            }, status=status.HTTP_400_BAD_REQUEST)

        challenge = WebAuthnHelper.base64url_to_bytes(challenge_b64)

        # Верифицируем ответ
        verification = WebAuthnHelper.verify_registration_response(
            request.session.get('fido2_registration_options'),
            json.dumps(request.data),
            challenge
        )

        # Сохраняем ключ в базе данных
        fido2_key = FIDO2Key.objects.create(
            user=request.user,
            name=key_name,
            credential_id=WebAuthnHelper.bytes_to_base64url(verification.credential_id),
            public_key=WebAuthnHelper.bytes_to_base64url(verification.credential_public_key),
            sign_count=verification.sign_count,
            aaguid=str(verification.aaguid) if verification.aaguid else None
        )

        # Активируем FIDO2 для пользователя
        request.user.fido2_enabled = True
        request.user.save()

        # Очищаем сессию
        request.session.pop('fido2_registration_challenge', None)
        request.session.pop('fido2_registration_options', None)
        request.session.pop('fido2_key_name', None)

        # Логируем регистрацию ключа
        AuthenticationLog.objects.create(
            user=request.user,
            auth_method='fido2',
            result='success',
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', ''),
            details='FIDO2 key registration'
        )

        return Response({
            'success': True,
            'message': 'Ключ успешно зарегистрирован',
            'key_id': fido2_key.id
        })

    except Exception as e:
        # Логируем ошибку
        AuthenticationLog.objects.create(
            user=request.user,
            auth_method='fido2',
            result='error',
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', ''),
            details=f'FIDO2 key registration error: {str(e)}'
        )

        return Response({
            'error': f'Ошибка при регистрации ключа: {str(e)}'
        }, status=status.HTTP_400_BAD_REQUEST)


@api_view(['POST'])
@permission_classes([AllowAny])
def fido2_authentication_start(request, username):
    """Начало процесса аутентификации FIDO2"""
    try:
        user = CustomUser.objects.get(username=username)
        user_credentials = FIDO2Key.objects.filter(user=user, is_active=True)

        if not user_credentials.exists():
            return Response({
                'error': 'У пользователя нет зарегистрированных FIDO2 ключей'
            }, status=status.HTTP_400_BAD_REQUEST)

        options, challenge = WebAuthnHelper.generate_authentication_options(user_credentials)

        # Сохраняем challenge в сессии
        request.session['fido2_authentication_challenge'] = WebAuthnHelper.bytes_to_base64url(challenge)
        request.session['fido2_authentication_user_id'] = user.id

        return Response({
            'options': json.loads(options_to_json(options))
        })

    except CustomUser.DoesNotExist:
        return Response({
            'error': 'Пользователь не найден'
        }, status=status.HTTP_404_NOT_FOUND)

    except Exception as e:
        return Response({
            'error': f'Ошибка при генерации опций аутентификации: {str(e)}'
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(['POST'])
@permission_classes([AllowAny])
def fido2_authentication_finish(request):
    """Завершение процесса аутентификации FIDO2"""
    try:
        # Получаем данные из сессии
        challenge_b64 = request.session.get('fido2_authentication_challenge')
        user_id = request.session.get('fido2_authentication_user_id')

        if not challenge_b64 or not user_id:
            return Response({
                'error': 'Данные аутентификации не найдены в сессии'
            }, status=status.HTTP_400_BAD_REQUEST)

        challenge = WebAuthnHelper.base64url_to_bytes(challenge_b64)

        # Получаем пользователя и его ключ
        user = CustomUser.objects.get(id=user_id)
        credential_id = request.data.get('id')

        try:
            fido2_key = FIDO2Key.objects.get(
                user=user,
                credential_id=credential_id,
                is_active=True
            )
        except FIDO2Key.DoesNotExist:
            return Response({
                'error': 'Ключ не найден или неактивен'
            }, status=status.HTTP_400_BAD_REQUEST)

        # Верифицируем ответ аутентификации
        verification = WebAuthnHelper.verify_authentication_response(
            credential_id,
            json.dumps(request.data),
            challenge,
            fido2_key.public_key,
            fido2_key.sign_count
        )

        # Обновляем счетчик подписей
        fido2_key.sign_count = verification.new_sign_count
        fido2_key.last_used = timezone.now()
        fido2_key.save()

        # Выполняем вход пользователя
        login(request, user)

        # Очищаем сессию
        request.session.pop('fido2_authentication_challenge', None)
        request.session.pop('fido2_authentication_user_id', None)

        # Логируем успешную аутентификацию
        AuthenticationLog.objects.create(
            user=user,
            auth_method='fido2',
            result='success',
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', ''),
            details='FIDO2 authentication'
        )

        return Response({
            'success': True,
            'message': 'Аутентификация выполнена успешно',
            'user': {
                'id': user.id,
                'username': user.username,
                'email': user.email
            }
        })

    except Exception as e:
        # Логируем ошибку аутентификации
        user_id = request.session.get('fido2_authentication_user_id')
        if user_id:
            try:
                user = CustomUser.objects.get(id=user_id)
                AuthenticationLog.objects.create(
                    user=user,
                    auth_method='fido2',
                    result='failure',
                    ip_address=get_client_ip(request),
                    user_agent=request.META.get('HTTP_USER_AGENT', ''),
                    details=f'FIDO2 authentication error: {str(e)}'
                )
            except CustomUser.DoesNotExist:
                pass

        return Response({
            'error': f'Ошибка при аутентификации: {str(e)}'
        }, status=status.HTTP_400_BAD_REQUEST)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def list_fido2_keys(request):
    """Получение списка FIDO2 ключей пользователя"""
    keys = FIDO2Key.objects.filter(user=request.user, is_active=True)
    serializer = FIDO2KeySerializer(keys, many=True)
    return Response(serializer.data)


@api_view(['DELETE'])
@permission_classes([IsAuthenticated])
def delete_fido2_key(request, key_id):
    """Удаление FIDO2 ключа"""
    try:
        key = FIDO2Key.objects.get(id=key_id, user=request.user)
        key.is_active = False
        key.save()

        # Проверяем, остались ли активные ключи
        active_keys_count = FIDO2Key.objects.filter(user=request.user, is_active=True).count()
        if active_keys_count == 0:
            request.user.fido2_enabled = False
            request.user.save()

        return Response({
            'success': True,
            'message': 'Ключ успешно удален'
        })

    except FIDO2Key.DoesNotExist:
        return Response({
            'error': 'Ключ не найден'
        }, status=status.HTTP_404_NOT_FOUND)


# Вспомогательные функции
def get_client_ip(request):
    """Получение IP-адреса клиента"""
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        ip = x_forwarded_for.split(',')[0]
    else:
        ip = request.META.get('REMOTE_ADDR')
    return ip