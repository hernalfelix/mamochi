'use strict';
// Mobile menu for pages without the live map script.
(() => {
  const btn = document.getElementById('menuBtn');
  if (!btn) return;
  btn.addEventListener('click', () => {
    const open = document.body.classList.toggle('nav-open');
    btn.setAttribute('aria-expanded', String(open));
  });
})();
