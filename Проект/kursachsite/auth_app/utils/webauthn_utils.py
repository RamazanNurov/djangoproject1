import base64
import json
import secrets
from django.conf import settings
from webauthn import (
    generate_registration_options,
    verify_registration_response,
    generate_authentication_options,
    verify_authentication_response,
    options_to_json,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    UserVerificationRequirement,
    PublicKeyCredentialDescriptor,
    RegistrationCredential,
    AuthenticationCredential,
)


class WebAuthnHelper:
    @staticmethod
    def generate_registration_options(user, user_display_name=None):
        """Генерация опций для регистрации нового ключа"""

        if user_display_name is None:
            user_display_name = user.get_full_name() or user.username

        # Генерируем случайный challenge
        challenge = secrets.token_bytes(32)

        options = generate_registration_options(
            rp_id=settings.FIDO2_RP_ID,
            rp_name=settings.FIDO2_RP_NAME,
            user_id=str(user.id).encode(),
            user_name=user.username,
            user_display_name=user_display_name,
            attestation="direct",
            authenticator_selection=AuthenticatorSelectionCriteria(
                user_verification=UserVerificationRequirement.PREFERRED
            ),
            challenge=challenge,
        )

        return options, challenge

    @staticmethod
    def verify_registration_response(options, response, expected_challenge):
        """Верификация ответа регистрации"""

        registration_verification = verify_registration_response(
            credential=RegistrationCredential.parse_raw(response),
            expected_challenge=expected_challenge,
            expected_origin=settings.FIDO2_ORIGIN,
            expected_rp_id=settings.FIDO2_RP_ID,
            require_user_verification=False,
        )

        return registration_verification

    @staticmethod
    def generate_authentication_options(user_credentials):
        """Генерация опций для аутентификации"""

        challenge = secrets.token_bytes(32)

        # Создаем список credential descriptors для известных ключей пользователя
        allow_credentials = []
        for cred in user_credentials:
            allow_credentials.append(
                PublicKeyCredentialDescriptor(
                    id=base64.urlsafe_b64decode(cred.credential_id + '=='),
                    type="public-key",
                )
            )

        options = generate_authentication_options(
            rp_id=settings.FIDO2_RP_ID,
            challenge=challenge,
            allow_credentials=allow_credentials,
            user_verification=UserVerificationRequirement.PREFERRED,
        )

        return options, challenge

    @staticmethod
    def verify_authentication_response(credential_id, response, expected_challenge, stored_public_key,
                                       stored_sign_count):
        """Верификация ответа аутентификации"""

        authentication_verification = verify_authentication_response(
            credential=AuthenticationCredential.parse_raw(response),
            expected_challenge=expected_challenge,
            expected_origin=settings.FIDO2_ORIGIN,
            expected_rp_id=settings.FIDO2_RP_ID,
            credential_public_key=base64.urlsafe_b64decode(stored_public_key + '=='),
            credential_current_sign_count=stored_sign_count,
            require_user_verification=False,
        )

        return authentication_verification

    @staticmethod
    def bytes_to_base64url(data):
        """Конвертация bytes в base64url"""
        return base64.urlsafe_b64encode(data).decode('utf-8').rstrip('=')

    @staticmethod
    def base64url_to_bytes(data):
        """Конвертация base64url в bytes"""
        padding = 4 - (len(data) % 4)
        if padding != 4:
            data += '=' * padding
        return base64.urlsafe_b64decode(data)