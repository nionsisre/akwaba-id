// Draws `branding.particles` on the page's decorative canvas: dots drifting at
// random, joined by a line when close. Decorative only: the canvas is hidden from
// assistive technologies, takes no pointer events, and the page works the same
// without this script. With "reduce motion" asked for, it draws one still frame.
(() => {
  const canvas = document.querySelector("canvas.particles");
  if (!canvas || !canvas.getContext) return;
  let cfg;
  try {
    cfg = JSON.parse(canvas.dataset.particles || "{}");
  } catch (_) {
    return;
  }
  const ctx = canvas.getContext("2d");
  const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let w = 0;
  let h = 0;
  let dots = [];

  const spawn = () => ({
    x: Math.random() * w,
    y: Math.random() * h,
    vx: (Math.random() - 0.5) * 2 * cfg.speed,
    vy: (Math.random() - 0.5) * 2 * cfg.speed,
    r: Math.max(0.5, Math.random() * cfg.size),
    a: Math.max(0.1, Math.random()) * cfg.opacity,
    c: cfg.colors[Math.floor(Math.random() * cfg.colors.length)],
  });

  const resize = () => {
    const dpr = window.devicePixelRatio || 1;
    w = window.innerWidth;
    h = window.innerHeight;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    // The density rule of particles.js: `count` dots per `area` thousand square pixels.
    const n = Math.min(500, Math.round(((w * h) / 1000) * (cfg.count / cfg.area)));
    while (dots.length < n) dots.push(spawn());
    dots.length = n;
  };

  const draw = () => {
    ctx.clearRect(0, 0, w, h);
    const d = cfg.link_distance;
    if (d > 0 && cfg.link_opacity > 0 && cfg.link_width > 0) {
      ctx.strokeStyle = cfg.link_color;
      ctx.lineWidth = cfg.link_width;
      for (let i = 0; i < dots.length; i++) {
        for (let j = i + 1; j < dots.length; j++) {
          const dx = dots[i].x - dots[j].x;
          const dy = dots[i].y - dots[j].y;
          const dist = Math.hypot(dx, dy);
          if (dist < d) {
            ctx.globalAlpha = cfg.link_opacity * (1 - dist / d);
            ctx.beginPath();
            ctx.moveTo(dots[i].x, dots[i].y);
            ctx.lineTo(dots[j].x, dots[j].y);
            ctx.stroke();
          }
        }
      }
    }
    for (const p of dots) {
      ctx.globalAlpha = p.a;
      ctx.fillStyle = p.c;
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.globalAlpha = 1;
  };

  const step = () => {
    for (const p of dots) {
      p.x += p.vx;
      p.y += p.vy;
      // Leaving one edge, a dot comes back by the opposite one.
      if (p.x < -p.r) p.x = w + p.r;
      else if (p.x > w + p.r) p.x = -p.r;
      if (p.y < -p.r) p.y = h + p.r;
      else if (p.y > h + p.r) p.y = -p.r;
    }
    draw();
    window.requestAnimationFrame(step);
  };

  resize();
  window.addEventListener("resize", () => {
    resize();
    if (still) draw();
  });
  if (still) draw();
  else window.requestAnimationFrame(step);
})();
