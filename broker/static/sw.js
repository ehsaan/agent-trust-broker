"use strict";
self.addEventListener("push", (e) => e.waitUntil(
  self.registration.showNotification("Trust broker", { body: "Approval waiting", icon: "/icon.png", tag: "waiting", renotify: true })));
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(clients.matchAll({ type: "window" }).then((w) => w.length ? w[0].focus() : clients.openWindow("/")));
});
