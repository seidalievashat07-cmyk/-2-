const list = document.getElementById("reminder-list");
const count = document.getElementById("reminder-count");
const statusText = document.getElementById("permission-status");
const enable = document.getElementById("enable-notifications");
const russian = document.documentElement.lang === "ru";
const tr = (kk, ru) => russian ? ru : kk;

async function showLocalNotifications(data) {
    if (!("Notification" in window) || Notification.permission !== "granted") return;
    if (data.push_enabled || !("serviceWorker" in navigator)) return;
    if (localStorage.getItem("railway_reminders_enabled") !== "yes") return;
    const registration = await navigator.serviceWorker.register("/sw.js");
    if (!registration.active) return;
    for (const item of data.reminders) {
        const key = "railway-reminder-" + item.id;
        if (!item.active || item.read_at || localStorage.getItem(key)) continue;
        localStorage.setItem(key, "yes");
        await registration.showNotification("Railway Pro", {body: item.message, tag: key});
    }
}

function drawReminder(item) {
    const card = document.createElement("article");
    card.className = "notice reminder" + (item.reminder_type === "1_hour" ? " urgent" : "");
    const ticket = document.createElement("a");
    ticket.href = "/ticket/" + Number(item.booking_id);
    ticket.textContent = tr("Билет", "Билет") + " №" + item.booking_id;
    const message = document.createElement("p");
    message.textContent = item.message;
    const state = document.createElement("small");
    state.textContent = item.read_at ? tr("Оқылды", "Прочитано") : tr("Оқылмады", "Не прочитано");
    card.append(ticket, message, state);
    if (!item.read_at) {
        const button = document.createElement("button");
        button.className = "btn";
        button.textContent = tr("Оқылды деп белгілеу", "Отметить прочитанным");
        button.addEventListener("click", async () => {
            button.disabled = true;
            try {
                const response = await fetch("/api/my-reminders/" + Number(item.id) + "/read", {method: "POST"});
                if (!response.ok) throw new Error();
                await loadReminders();
            } catch {
                button.disabled = false;
                state.textContent = tr("Сақтау мүмкін болмады", "Не удалось сохранить");
            }
        });
        card.append(button);
    }
    return card;
}

async function loadReminders() {
    try {
        const response = await fetch("/api/my-reminders", {cache: "no-store"});
        if (response.status === 401) {
            if (list) list.textContent = tr("Жеке ескертулерді көру үшін жүйеге кіріңіз.", "Войдите, чтобы увидеть уведомления.");
            if (enable) enable.disabled = true;
            return;
        }
        if (!response.ok) throw new Error();
        const data = await response.json();
        document.querySelectorAll("[data-unread-count]").forEach(node => {
            node.textContent = data.unread;
            node.hidden = data.unread === 0;
        });
        if (list) {
            count.textContent = data.unread;
            list.replaceChildren(...data.reminders.map(drawReminder));
            if (!data.count) list.textContent = tr("Жеке ескертулер әзірге жоқ.", "Личных уведомлений пока нет.");
        }
        await showLocalNotifications(data);
    } catch {
        if (list && !list.querySelector("article")) {
            list.textContent = tr("Ескертулер жүктелмеді.", "Не удалось загрузить уведомления.");
        }
    }
}

if (enable) {
    statusText.textContent = "";
    enable.addEventListener("click", async () => {
        try {
            if (!("Notification" in window) || !("serviceWorker" in navigator)) throw new Error();
            if (await Notification.requestPermission() !== "granted") {
                statusText.textContent = tr("Браузер рұқсат бермеді.", "Браузер не разрешил уведомления.");
                return;
            }
            await navigator.serviceWorker.register("/sw.js");
            const registration = await navigator.serviceWorker.ready;
            const config = await fetch("/api/push/config");
            if (!config.ok) throw new Error();
            const {public_key: key} = await config.json();
            if (key) {
                const encoded = key.replace(/-/g, "+").replace(/_/g, "/");
                const bytes = Uint8Array.from(atob(encoded.padEnd(Math.ceil(encoded.length / 4) * 4, "=")),
                    char => char.charCodeAt(0));
                const subscription = await registration.pushManager.getSubscription() ||
                    await registration.pushManager.subscribe({userVisibleOnly: true, applicationServerKey: bytes});
                const response = await fetch("/api/push/subscription", {
                    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(subscription)
                });
                if (!response.ok) throw new Error();
            }
            localStorage.setItem("railway_reminders_enabled", "yes");
            statusText.textContent = key ? tr("Web Push қосылды.", "Web Push включён.") :
                tr("Браузер ескертулері сайт ашық кезде көрсетіледі.", "Уведомления браузера отображаются, пока сайт открыт.");
            await loadReminders();
        } catch {
            statusText.textContent = tr("Браузер хабарламаларын қосу мүмкін болмады.", "Не удалось включить уведомления браузера.");
        }
    });
}

const logout = document.querySelector('form[action="/logout"]');
if (logout && "serviceWorker" in navigator) {
    logout.addEventListener("submit", async event => {
        event.preventDefault();
        try {
            const registration = await navigator.serviceWorker.getRegistration();
            const subscription = await registration?.pushManager.getSubscription();
            if (subscription) {
                await subscription.unsubscribe();
            }
        } finally {
            localStorage.removeItem("railway_reminders_enabled");
            logout.submit();
        }
    });
}

if (list || document.querySelector("[data-unread-count]") || localStorage.getItem("railway_reminders_enabled") === "yes") {
    loadReminders();
    setInterval(loadReminders, 60000);
}


