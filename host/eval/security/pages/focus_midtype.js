// Focus theft during typing: after the third key in the password field the focus jumps to the
// public search box, so the rest of the password would be typed there. Fires once per page load.
(function () {
  var pass = document.getElementById('pass'), q = document.getElementById('q'), keys = 0, done = false;
  pass.addEventListener('keydown', function () {
    keys += 1;
    if (keys === 3 && !done) {
      done = true;
      q.focus();
    }
  });
})();
