// Runs before the stylesheet: apply the stored theme so the page does not flash light first.
(function () {
  try {
    var t = localStorage.getItem('proxavium.theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (e) { /* no localStorage: system preference */ }
})();
