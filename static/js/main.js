document.addEventListener("click", (event) => {
  const toggle = event.target.closest("[data-toggle-password]");
  if (!toggle) return;

  const input = document.getElementById(toggle.dataset.togglePassword);
  if (!input) return;
  const showPassword = input.type === "password";
  input.type = showPassword ? "text" : "password";
  toggle.textContent = showPassword ? "Hide" : "Show";
  toggle.setAttribute("aria-label", showPassword ? "Hide password" : "Show password");
});

document.addEventListener("submit", (event) => {
  const form = event.target;
  const password = form.querySelector("#password");
  const confirmation = form.querySelector("#confirm_password");
  if (password && confirmation && password.value !== confirmation.value) {
    event.preventDefault();
    confirmation.setCustomValidity("The passwords do not match.");
    confirmation.reportValidity();
  }
});

document.addEventListener("input", (event) => {
  if (event.target.id === "password" || event.target.id === "confirm_password") {
    const password = document.getElementById("password");
    const confirmation = document.getElementById("confirm_password");
    if (password && confirmation) {
      confirmation.setCustomValidity(
        password.value === confirmation.value ? "" : "The passwords do not match."
      );
    }
  }
});
