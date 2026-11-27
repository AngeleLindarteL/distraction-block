// Applies the saved theme before first paint to avoid a flash.
(function () {
  var t = "system";
  try { t = localStorage.getItem("theme") || "system"; } catch (e) { /* ignore */ }
  if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
})();
