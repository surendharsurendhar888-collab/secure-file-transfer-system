document.addEventListener("DOMContentLoaded", () => {
  const flashes = document.querySelectorAll(".flash");
  setTimeout(() => flashes.forEach(f => f.remove()), 4000);
});
