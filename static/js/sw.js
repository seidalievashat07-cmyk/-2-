
self.addEventListener("install", (event) => {
    self.skipWaiting();
});

self.addEventListener("activate", (event) => {
    event.waitUntil(self.clients.claim());
});

self.addEventListener("push", (event) => {
    let data = {
        title: "🚆 Railway Pro",
        body: "Сізге жаңа хабарлама келді."
    };

    if (event.data) {
        try {
            data = { ...data, ...event.data.json() };
        } catch (error) {
            data.body = event.data.text();
        }
    }

    event.waitUntil(
        self.registration.showNotification(data.title, {
            body: data.body,
            tag: data.tag || "railway-notification",
            data: {
                url: "/notifications"
            }
        })
    );
});

self.addEventListener("notificationclick", (event) => {
    event.notification.close();

    event.waitUntil((async () => {
        const windows = await self.clients.matchAll({type: "window", includeUncontrolled: true});
        const existing = windows.find(client => new URL(client.url).pathname === "/notifications");
        if (existing) return existing.focus();
        return self.clients.openWindow("/notifications");
    })());
});
