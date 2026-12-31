// Submits the language form as soon as a language is picked, instead of through its
// visible button. Without this script the button still works: this only hides it once
// it knows that picking a language submits the form on its own.
document.querySelectorAll("form.lang-switch").forEach((form) => {
  const select = form.querySelector("select[name=lang]");
  const submit = form.querySelector("button[type=submit]");
  if (!select || !submit) return;
  submit.hidden = true;
  select.addEventListener("change", () => form.submit());
});
