// Утилиты для работы с интерфейсом
const UI = {
    // Показать уведомление
    showAlert(message, type = 'info') {
        const alertContainer = document.getElementById('alertContainer') || createAlertContainer();

        const alertId = 'alert-' + Date.now();
        const alertHTML = `
            <div id="${alertId}" class="alert alert-${type} alert-dismissible fade show" role="alert">
                ${message}
                <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
            </div>
        `;

        alertContainer.insertAdjacentHTML('afterbegin', alertHTML);

        // Автоматическое скрытие для success/info сообщений
        if (type === 'success' || type === 'info') {
            setTimeout(() => {
                const alertElement = document.getElementById(alertId);
                if (alertElement) {
                    bootstrap.Alert.getInstance(alertElement)?.close();
                }
            }, 5000);
        }
    },

    // Показать индикатор загрузки
    showLoading(element) {
        if (element) {
            element.classList.add('loading');
            const originalText = element.innerHTML;
            element.innerHTML = '<span class="spinner-border spinner-border-sm" role="status"></span> Загрузка...';
            element.dataset.originalText = originalText;
        }
    },

    // Скрыть индикатор загрузки
    hideLoading(element) {
        if (element && element.dataset.originalText) {
            element.classList.remove('loading');
            element.innerHTML = element.dataset.originalText;
            delete element.dataset.originalText;
        }
    },

    // Обновить список ключей
    updateKeysList(keys) {
        const keysList = document.getElementById('keysList');
        if (!keysList) return;

        if (keys.length === 0) {
            keysList.innerHTML = `
                <div class="text-center py-5">
                    <i class="bi bi-key display-1 text-muted"></i>
                    <p class="mt-3 text-muted">У вас нет зарегистрированных ключей</p>
                    <button class="btn btn-primary mt-2" onclick="startKeyRegistration()">
                        Добавить первый ключ
                    </button>
                </div>
            `;
            return;
        }

        let html = '';
        keys.forEach(key => {
            html += `
                <div class="key-item border-bottom pb-3 mb-3">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <h6 class="mb-1">${key.name}</h6>
                            <p class="text-muted mb-1 small">${key.type}</p>
                            <p class="text-muted mb-0 small">Добавлен: ${key.createdAt}</p>
                            ${key.lastUsed ? `<p class="text-muted mb-0 small">Последнее использование: ${key.lastUsed}</p>` : ''}
                        </div>
                        <button class="btn btn-outline-danger btn-sm" onclick="deleteKey(${key.id})">
                            Удалить
                        </button>
                    </div>
                </div>
            `;
        });

        keysList.innerHTML = html;
    }
};

// Создание контейнера для уведомлений если его нет
function createAlertContainer() {
    const container = document.createElement('div');
    container.id = 'alertContainer';
    container.className = 'position-fixed top-0 end-0 p-3';
    container.style.zIndex = '9999';
    document.body.appendChild(container);
    return container;
}