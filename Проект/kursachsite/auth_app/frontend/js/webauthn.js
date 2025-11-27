// Функции для работы с WebAuthn API
const WebAuthn = {
    // Начало регистрации ключа
    async startRegistration(keyName = 'Мой ключ') {
        try {
            UI.showAlert('Подготовка к регистрации ключа...', 'info');

            // Здесь будет вызов бекенда для получения challenge
            const registrationOptions = {
                challenge: new Uint8Array(32),
                rp: {
                    name: "FIDO2 Demo System",
                    id: window.location.hostname
                },
                user: {
                    id: new Uint8Array(16),
                    name: "user@example.com",
                    displayName: "Demo User"
                },
                pubKeyCredParams: [
                    { type: "public-key", alg: -7 },
                    { type: "public-key", alg: -257 }
                ],
                timeout: 60000,
                attestation: "direct"
            };

            // Создание нового ключа
            const credential = await navigator.credentials.create({
                publicKey: registrationOptions
            });

            UI.showAlert('Ключ успешно создан!', 'success');

            // Здесь будет отправка credential на бекенд
            console.log('Credential создан:', credential);

            // Обновляем интерфейс
            if (typeof loadUserKeys === 'function') {
                loadUserKeys();
            }

        } catch (error) {
            console.error('Ошибка регистрации:', error);

            if (error.name === 'NotAllowedError') {
                UI.showAlert('Регистрация отменена пользователем', 'warning');
            } else if (error.name === 'InvalidStateError') {
                UI.showAlert('Этот ключ уже зарегистрирован', 'warning');
            } else {
                UI.showAlert('Ошибка регистрации ключа: ' + error.message, 'danger');
            }
        }
    },

    // Начало аутентификации
    async startAuthentication(username) {
        try {
            UI.showAlert('Запрос аутентификации...', 'info');

            // Здесь будет вызов бекенда для получения challenge
            const authOptions = {
                challenge: new Uint8Array(32),
                timeout: 60000,
                userVerification: 'preferred'
            };

            // Аутентификация с помощью ключа
            const assertion = await navigator.credentials.get({
                publicKey: authOptions
            });

            UI.showAlert('Аутентификация успешна!', 'success');

            // Здесь будет отправка assertion на бекенд
            console.log('Assertion получен:', assertion);

            // Перенаправление или обновление интерфейса
            setTimeout(() => {
                if (window.location.pathname.includes('login.html')) {
                    window.location.href = 'dashboard.html';
                }
            }, 1000);

        } catch (error) {
            console.error('Ошибка аутентификации:', error);

            if (error.name === 'NotAllowedError') {
                UI.showAlert('Аутентификация отменена пользователем', 'warning');
            } else {
                UI.showAlert('Ошибка аутентификации: ' + error.message, 'danger');
            }
        }
    },

    // Проверка поддержки WebAuthn
    checkSupport() {
        const supported = !!window.PublicKeyCredential;

        if (!supported) {
            UI.showAlert(
                'Ваш браузер не поддерживает WebAuthn. Попробуйте использовать современный браузер.',
                'warning'
            );
        }

        return supported;
    }
};

// Инициализация при загрузке страницы
document.addEventListener('DOMContentLoaded', function() {
    // Проверяем поддержку WebAuthn и показываем соответствующие элементы
    if (WebAuthn.checkSupport()) {
        // Показываем FIDO2-специфичные элементы
        const fido2Elements = document.querySelectorAll('[data-fido2-only]');
        fido2Elements.forEach(el => {
            el.style.display = 'block';
        });
    }
});