(function () {
  if (window.lucide) {
    window.lucide.createIcons();
  }

  var nav = document.querySelector("[data-main-nav]");
  var navToggle = document.querySelector("[data-nav-toggle]");

  if (nav && navToggle) {
    navToggle.addEventListener("click", function () {
      var isOpen = nav.classList.toggle("is-open");
      document.body.classList.toggle("menu-open", isOpen);
      navToggle.setAttribute("aria-expanded", isOpen ? "true" : "false");
    });

    nav.addEventListener("click", function (event) {
      if (event.target && event.target.tagName === "A") {
        nav.classList.remove("is-open");
        document.body.classList.remove("menu-open");
        navToggle.setAttribute("aria-expanded", "false");
      }
    });
  }

  document.querySelectorAll(".faq-item").forEach(function (item, index) {
    var button = item.querySelector("button");
    if (!button) {
      return;
    }

    if (index === 0) {
      item.classList.add("is-open");
    }

    button.addEventListener("click", function () {
      var shouldOpen = button.getAttribute("aria-expanded") !== "true";

      document.querySelectorAll(".faq-item").forEach(function (otherItem) {
        var otherButton = otherItem.querySelector("button");
        otherItem.classList.remove("is-open");
        if (otherButton) {
          otherButton.setAttribute("aria-expanded", "false");
        }
      });

      item.classList.toggle("is-open", shouldOpen);
      button.setAttribute("aria-expanded", shouldOpen ? "true" : "false");
    });
  });

  // IntersectionObserver for scroll animations
  var observerOptions = {
    root: null,
    rootMargin: '0px',
    threshold: 0.15
  };
  
  var observer = new IntersectionObserver(function(entries, observer) {
    entries.forEach(function(entry) {
      if (entry.isIntersecting) {
        entry.target.classList.add('visible');
        observer.unobserve(entry.target); // Stop observing once visible
      }
    });
  }, observerOptions);

  document.querySelectorAll('.fade-in').forEach(function(el) {
    observer.observe(el);
  });

  // Carousel Logic
  var carouselContainer = document.getElementById("testimonialCarousel");
  if (carouselContainer) {
    var track = carouselContainer.querySelector(".carousel-track");
    var slides = Array.from(track.children);
    var nextButton = carouselContainer.querySelector(".carousel-button.next");
    var prevButton = carouselContainer.querySelector(".carousel-button.prev");
    var dotsContainer = carouselContainer.querySelector(".carousel-dots");
    
    // Create dots
    slides.forEach(function(_, i) {
      var dot = document.createElement("button");
      dot.classList.add("carousel-dot");
      if (i === 0) dot.classList.add("active");
      dot.addEventListener("click", function() {
        moveToSlide(i);
      });
      dotsContainer.appendChild(dot);
    });
    
    var dots = Array.from(dotsContainer.children);
    var currentIndex = 0;
    var slideWidth = slides[0].getBoundingClientRect().width + 18; // plus gap
    
    function moveToSlide(index) {
      if (index < 0 || index >= slides.length) return;
      track.scrollTo({ left: index * slideWidth, behavior: 'smooth' });
      
      dots.forEach(d => d.classList.remove("active"));
      dots[index].classList.add("active");
      currentIndex = index;
    }
    
    nextButton.addEventListener("click", function() {
      if (currentIndex < slides.length - 1) {
        moveToSlide(currentIndex + 1);
      } else {
        moveToSlide(0); // loop back
      }
    });
    
    prevButton.addEventListener("click", function() {
      if (currentIndex > 0) {
        moveToSlide(currentIndex - 1);
      } else {
        moveToSlide(slides.length - 1); // loop to end
      }
    });
    
    // Handle manual scrolling updating the dots
    var isScrolling;
    track.addEventListener('scroll', function() {
      window.clearTimeout(isScrolling);
      isScrolling = setTimeout(function() {
        var scrollPos = track.scrollLeft;
        var newIndex = Math.round(scrollPos / slideWidth);
        if(newIndex !== currentIndex && newIndex >= 0 && newIndex < slides.length) {
          dots.forEach(d => d.classList.remove("active"));
          dots[newIndex].classList.add("active");
          currentIndex = newIndex;
        }
      }, 66);
    });
    
    // Recalculate width on resize
    window.addEventListener('resize', function() {
      slideWidth = slides[0].getBoundingClientRect().width + 18;
    });
  }

})();
