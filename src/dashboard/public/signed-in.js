/* global window, document, URLSearchParams, setTimeout */
/* signed-in.html: in the sign-in popup (?popup=1) close after a short hello; the opener (session.js) reads
 * __edrSignedIn and leaves the closing to this page. ?popup=1 is the signal even when the identity
 * provider's Cross-Origin-Opener-Policy cut window.opener on the way back. Opened in a tab: a link home. */
(function () {
  'use strict';
  window.__edrSignedIn = true;
  var CLOSE_MS = 1500;
  var popup = new URLSearchParams(window.location.search).get('popup') === '1';
  var text = document.getElementById('signed-in-text');
  var home = document.getElementById('signed-in-home');
  if (!popup) {
    if (home) home.hidden = false;
    return;
  }
  if (text) text.textContent = 'Whatever you had open in BitDefender Helper tool is still where you left it. This window closes by itself.';
  setTimeout(function () {
    window.close();
    // Some browsers refuse to close a window that went through other sites: offer the way back instead
    setTimeout(function () {
      if (text) text.textContent = 'You can close this window: the dashboard has picked up your sign-in.';
      if (home) home.hidden = false;
    }, 300);
  }, CLOSE_MS);
})();
