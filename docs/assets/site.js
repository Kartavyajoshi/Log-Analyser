(function () {
  try {
    var saved = localStorage.getItem("log-analyser-site-theme");
    var theme = saved === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", theme);
  } catch (e) {}

  document.addEventListener("DOMContentLoaded", function () {
    var themeBtn = document.getElementById("site-theme-toggle");
    if (themeBtn) {
      var syncThemeBtn = function () {
        var current = document.documentElement.getAttribute("data-theme") || "light";
        themeBtn.textContent = current === "dark" ? "☀ Light" : "☾ Dark";
      };
      syncThemeBtn();
      themeBtn.addEventListener("click", function () {
        var current = document.documentElement.getAttribute("data-theme") || "light";
        var next = current === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        try { localStorage.setItem("log-analyser-site-theme", next); } catch (e) {}
        syncThemeBtn();
      });
    }

    var menuBtn = document.getElementById("site-menu-toggle");
    var nav = document.getElementById("site-nav");
    if (menuBtn && nav) {
      menuBtn.addEventListener("click", function () {
        var open = nav.classList.toggle("open");
        menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
      });
    }

    document.querySelectorAll(".copy-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var card = btn.closest(".code-card");
        var code = card ? card.querySelector("pre") : null;
        if (!code || !navigator.clipboard) return;
        navigator.clipboard.writeText(code.textContent || "").then(function () {
          var orig = btn.textContent;
          btn.textContent = "Copied!";
          setTimeout(function () { btn.textContent = orig; }, 1600);
        }).catch(function () {});
      });
    });

    var formatFilter = document.getElementById("format-search");
    if (formatFilter) {
      formatFilter.addEventListener("input", function () {
        var q = formatFilter.value.trim().toLowerCase();
        document.querySelectorAll("[data-format-card]").forEach(function (card) {
          var text = (card.textContent || "").toLowerCase();
          card.hidden = q !== "" && text.indexOf(q) === -1;
        });
      });
    }

    var lightbox = document.getElementById("lightbox");
    var lightboxImg = document.getElementById("lightbox-img");
    var lightboxTitle = document.getElementById("lightbox-title");
    var lightboxClose = document.getElementById("lightbox-close");
    if (lightbox && lightboxImg && lightboxTitle) {
      document.querySelectorAll(".gallery-thumb").forEach(function (btn) {
        btn.addEventListener("click", function () {
          var img = btn.querySelector("img");
          if (!img) return;
          lightboxImg.src = img.src;
          lightboxImg.alt = img.alt;
          lightboxTitle.textContent = btn.dataset.caption || img.alt || "Screenshot";
          lightbox.hidden = false;
        });
      });
      var closeBox = function () { lightbox.hidden = true; };
      if (lightboxClose) lightboxClose.addEventListener("click", closeBox);
      lightbox.addEventListener("click", function (e) {
        if (e.target === lightbox) closeBox();
      });
      document.addEventListener("keydown", function (e) {
        if (e.key === "Escape" && !lightbox.hidden) closeBox();
      });
    }
  });
})();
