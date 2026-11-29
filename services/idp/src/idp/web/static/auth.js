// Show/hide toggle for password fields. Progressive: without JS the field is a plain password input.
// Same-origin script: the CSP forbids anything inline.
(() => {
  document.querySelectorAll(".password").forEach((box) => {
    const input = box.querySelector("input");
    if (!input) return;
    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "toggle";
    toggle.textContent = "Show";
    toggle.setAttribute("aria-controls", input.id);
    toggle.addEventListener("click", () => {
      const reveal = input.type === "password";
      input.type = reveal ? "text" : "password";
      toggle.textContent = reveal ? "Hide" : "Show";
    });
    box.append(toggle);
  });
})();
