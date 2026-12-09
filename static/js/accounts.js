document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-confirm-delete]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm("Remove this simulated account record? This cannot be undone.")) {
        event.preventDefault();
      }
    });
  });
});
