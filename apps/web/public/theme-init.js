// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
// Applies the saved theme before first paint. Kept as a file so the Content Security Policy needs no 'unsafe-inline'.
/* global localStorage, window, document */
(function () {
  var dark = false;
  try {
    var t = localStorage.getItem('vigilo.theme');
    dark = t ? t === 'dark' : window.matchMedia('(prefers-color-scheme: dark)').matches;
  } catch (_e) {
    dark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  }
  if (dark) document.documentElement.classList.add('dark');
})();
