// The browser submits ordinary forms; this prevents accidental repeat clicks.
for (const form of document.querySelectorAll("form[data-submit-once]")) {
    form.addEventListener("submit", event => {
        if (form.getAttribute("aria-busy") === "true") {
            event.preventDefault();
            return;
        }
        form.setAttribute("aria-busy", "true");
        if (event.submitter) {
            event.submitter.textContent = form.dataset.submitOnce;
            event.submitter.disabled = true;
        }
    });
}

window.addEventListener("pageshow", event => {
    if (event.persisted) window.location.reload();
});

