"use strict";
const form = document.getElementById("login");
const msg = document.getElementById("msg");

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const button = form.querySelector("button");
  button.disabled = true;
  msg.textContent = "";
  try {
    const r = await fetch("/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: form.password.value }),
    });
    if (r.ok) return location.replace("/");
    msg.textContent = (await r.json()).error;
    form.password.select();
  } catch {
    msg.textContent = "The bridge did not answer. Check that it is running.";
  }
  button.disabled = false;
});
