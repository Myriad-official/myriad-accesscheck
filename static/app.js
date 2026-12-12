(() => {
  const toggle = document.getElementById('theme');
  if (!toggle) return;
  try {
    if (localStorage.getItem('theme') === 'dark') document.documentElement.classList.add('dark');
  } catch (_) {}
  toggle.addEventListener('click', () => {
    document.documentElement.classList.toggle('dark');
    try {
      localStorage.setItem('theme', document.documentElement.classList.contains('dark') ? 'dark' : 'light');
    } catch (_) {}
  });
})();
