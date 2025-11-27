// Общие функции аутентификации
const Auth = {
    // Проверка поддержки WebAuthn
    isWebAuthnSupported() {
        return !!window.PublicKeyCredential;
    },

    // Проверка поддержки платформенных authenticators
    isPlatformAuthenticatorSupported() {
        if (!this.isWebAuthnSupported()) return false;

        return PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable
            ? PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
            : Promise.resolve(false);
    },

    // Базовая валидация email
    validateEmail(email) {
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        return emailRegex.test(email);
    },

    // Валидация пароля
    validatePassword(password) {
        return password.length >= 8;
    },

    // Сохранение данных в localStorage
    setStorage(key, value) {
        try {
            localStorage.setItem(key, JSON.stringify(value));
        } catch (e) {
            console.warn('LocalStorage недоступен:', e);
        }
    },

    // Получение данных из localStorage
    getStorage(key) {
        try {
            return JSON.parse(localStorage.getItem(key));
        } catch (e) {
            console.warn('Ошибка чтения из LocalStorage:', e);
            return null;
        }
    },

    // Удаление данных из localStorage
    removeStorage(key) {
        try {
            localStorage.removeItem(key);
        } catch (e) {
            console.warn('Ошибка удаления из LocalStorage:', e);
        }
    }
};

// Эмуляция API вызовов (заглушки)
const API = {
    async register(userData) {
        // Заглушка для регистрации
        return new Promise((resolve) => {
            setTimeout(() => {
                resolve({ success: true, userId: 'user-' + Date.now() });
            }, 1000);
        });
    },

    async login(credentials) {
        // Заглушка для входа
        return new Promise((resolve) => {
            setTimeout(() => {
                resolve({ success: true, token: 'fake-jwt-token' });
            }, 1000);
        });
    },

    async checkFIDO2Support(login) {
        // Заглушка для проверки поддержки FIDO2
        return new Promise((resolve) => {
            setTimeout(() => {
                resolve({ hasFIDO2: Math.random() > 0.5 });
            }, 500);
        });
    }
};