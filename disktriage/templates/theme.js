(() => {
  const key = 'disktriage-theme';
  const system = window.matchMedia('(prefers-color-scheme: dark)');
  const choices = ['system', 'light', 'dark'];
  let mode = 'system';
  try {
    const saved = localStorage.getItem(key);
    if (choices.includes(saved)) mode = saved;
  } catch (_) { /* A local-file viewer may disable storage. */ }

  function apply() {
    document.documentElement.dataset.theme = mode === 'system'
      ? (system.matches ? 'dark' : 'light') : mode;
    document.querySelectorAll('[data-theme-choice]').forEach(button => {
      button.setAttribute('aria-pressed', String(button.dataset.themeChoice === mode));
    });
  }

  apply();
  system.addEventListener('change', apply);
  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('[data-theme-choice]').forEach(button => {
      button.addEventListener('click', () => {
        mode = button.dataset.themeChoice;
        try { localStorage.setItem(key, mode); } catch (_) { /* Optional persistence. */ }
        apply();
      });
    });
    apply();
  });
})();
